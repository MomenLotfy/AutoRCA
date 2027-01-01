const form = document.querySelector("#analysis-form");
const submitButton = document.querySelector("#submit-button");
const status = document.querySelector("#status");
const results = document.querySelector("#results");
const emptyState = document.querySelector("#empty-state");
const historyList = document.querySelector("#history-list");
const historyDetail = document.querySelector("#history-detail");
const historyStatus = document.querySelector("#history-status");
const historyRefresh = document.querySelector("#history-refresh");

const SOURCE_LABELS = {
  traceback: "Application traceback",
  git_diff: "Git diff",
  docker_output: "Docker output",
  ci_log: "CI log",
  test_output: "Test output",
  k8s_pod: "Kubernetes pod",
  k8s_events: "Kubernetes events",
  docker_events: "Docker events",
  kernel_log: "Kernel log",
};

// التوكن: من الـfragment (#t=...) عند فتح الرابط، وبعدها من sessionStorage.
// الـfragment بيتشال من شريط العنوان بعد الحفظ عشان ما يفضلش في التاريخ
// ولا في أي نسخة من الرابط بتتشارك.
const TOKEN_KEY = "autorca.web.token";

const storeTokenFromFragment = () => {
  const raw = String(window.location.hash || "").replace(/^#/, "");
  if (!raw) return "";
  const params = new URLSearchParams(raw);
  const token = String(params.get("t") || "").trim();
  if (!token) return "";
  try {
    sessionStorage.setItem(TOKEN_KEY, token);
  } catch (error) {
    // sessionStorage مقفول: التوكن هيفضل في الذاكرة للجلسة دي بس.
  }
  history.replaceState(null, "", window.location.pathname + window.location.search);
  return token;
};

const storedToken = () => {
  try {
    return String(sessionStorage.getItem(TOKEN_KEY) || "").trim();
  } catch (error) {
    return "";
  }
};

const fragmentToken = storeTokenFromFragment();

const text = (selector, value) => {
  const node = document.querySelector(selector);
  if (node) node.textContent = value ?? "—";
};

const setStatus = (message, kind) => {
  status.hidden = false;
  status.dataset.kind = kind || "notice";
  status.textContent = message;
};

const clearStatus = () => {
  status.hidden = true;
  status.textContent = "";
  delete status.dataset.kind;
};


// Approved prototype presentation: source cards, run cards, KPI report.
const SOURCE_ICONS = { github: "🐙", docker: "🐳", kubernetes: "☸️", local_files: "🗂️" };
const SOURCE_TITLES = { github: "GitHub Actions", docker: "Docker",
  kubernetes: "Kubernetes", local_files: "Local evidence files" };
function sourceCard(entry) {
  const row = document.createElement("div");
  row.className = "source";
  const icon = document.createElement("div");
  icon.className = "ic"; icon.textContent = SOURCE_ICONS[entry.source] || "◉";
  const body = document.createElement("div");
  const title = document.createElement("h4");
  title.textContent = SOURCE_TITLES[entry.source] || humanize(entry.source);
  const detail = document.createElement("p");
  detail.textContent = entry.detail || "";
  body.append(title, detail);
  const badge = document.createElement("span");
  const collected = entry.state === "collected";
  badge.className = "badge " + (collected ? "b-ok" : "b-na");
  badge.textContent = collected ? "COLLECTED" : "UNAVAILABLE";
  row.append(icon, body, badge);
  return row;
}
function renderSourceCards(box, entries) {
  box.replaceChildren();
  (Array.isArray(entries) ? entries : []).forEach((e) => box.append(sourceCard(e)));
}

const humanize = (label) => String(label || "").replace(/_/g, " ");

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const data = Object.fromEntries(new FormData(form).entries());
  const token = String(data.token || "").trim() || storedToken() || fragmentToken;
  delete data.token;
  data.no_diff = form.no_diff.checked;
  // الخادم بيفرّق بين "مفيش commit" و"commit فاضي" (الفاضي 400)، فالحقل
  // الفاضي بيتبعت مش موجود بدل ما يتبعت كنص فاضي.
  if (typeof data.commit === "string" && !data.commit.trim()) delete data.commit;
  // Wave 4b: chosen upload files switch the request to multipart. The
  // browser sets the Content-Type boundary itself; file inputs never
  // ride along in the JSON body.
  const chosenFiles = [...form.querySelectorAll('input[type="file"]')]
    .filter((input) => input.files && input.files.length > 0);
  for (const key of Object.keys(data)) {
    if (key.endsWith("_file")) delete data[key];
  }

  submitButton.disabled = true;
  submitButton.textContent = "Running analysis…";
  form.setAttribute("aria-busy", "true");
  results.hidden = true;
  document.querySelector("#skeleton").hidden = false;
  const stages = [
    "Reading the Git diff and the evidence files…",
    "Classifying evidence against the configured rules…",
    "Weighing the evidence and deciding, or abstaining…",
  ];
  let stage = 0;
  setStatus(stages[stage], "loading");
  const stageTimer = setInterval(() => {
    stage = Math.min(stage + 1, stages.length - 1);
    setStatus(stages[stage], "loading");
  }, 1600);

  try {
    const headers = {};
    if (token) headers["X-AutoRCA-Token"] = token;

    let body;
    if (chosenFiles.length > 0) {
      const multipart = new FormData();
      for (const [key, value] of Object.entries(data)) {
        multipart.append(key, String(value));
      }
      for (const input of chosenFiles) {
        multipart.append(input.name, input.files[0]);
      }
      body = multipart;
    } else {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(data);
    }

    const response = await fetch("/api/analyze", {
      method: "POST",
      headers,
      body,
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || `The server answered ${response.status}.`);

    clearStatus();
    render(payload);
    if (payload.history && payload.history.stored) {
      loadHistory(token);
    }
  } catch (error) {
    setStatus(error.message || "The analysis could not run.", "error");
  } finally {
    clearInterval(stageTimer);
    document.querySelector("#skeleton").hidden = true;
    submitButton.disabled = false;
    submitButton.textContent = "Run analysis";
    form.removeAttribute("aria-busy");
  }
});

const currentToken = () => {
  const field = form.querySelector('input[name="token"]');
  return String((field && field.value) || "").trim() || storedToken() || fragmentToken;
};

const setHistoryStatus = (message) => {
  if (!historyStatus) return;
  historyStatus.hidden = !message;
  historyStatus.textContent = message || "";
};

async function loadHistory(token) {
  if (!historyList) return;
  const headers = {};
  const effective = token || currentToken();
  if (effective) headers["X-AutoRCA-Token"] = effective;
  try {
    const response = await fetch("/api/history", { headers });
    const payload = await response.json().catch(() => ({}));
    if (response.status === 404) {
      historyList.replaceChildren();
      setHistoryStatus("History is off on this server. Set AUTORCA_HISTORY_DIR to store redacted summaries.");
      return;
    }
    if (!response.ok) throw new Error(payload.error || `The server answered ${response.status}.`);
    const records = Array.isArray(payload.records) ? payload.records : [];
    historyList.replaceChildren();
    if (records.length === 0) {
      const row = document.createElement("div");
      row.className = "evidence--empty";
      row.textContent = "No stored investigations yet.";
      historyList.append(row);
      setHistoryStatus("");
      return;
    }
    records.forEach((record, index) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "history-row";
      const when = String(record.recorded_at || "").slice(0, 16).replace("T", " ");
      const diagnosed = Boolean(record.root_cause);
      const outcome = diagnosed
        ? humanize(record.root_cause)
        : String(record.status || "unknown").replace(/_/g, " ");
      const confidence = typeof record.confidence === "number"
        ? ` · ${record.confidence.toFixed(2)} (rule weight)` : "";
      const main = document.createElement("span");
      const bold = document.createElement("b"); bold.textContent = outcome;
      const small = document.createElement("small");
      small.textContent = `${when}${confidence}`;
      main.append(bold, small);
      const tag = document.createElement("span");
      tag.className = "tag " + (diagnosed ? "tag-diag" : "tag-abst");
      tag.textContent = diagnosed ? "DIAGNOSED" : "ABSTAINED";
      tag.style.marginLeft = "auto";
      row.append(main, tag);
      row.addEventListener("click", () => showHistoryRecord(record.id, effective));
      historyList.append(row);
    });
    setHistoryStatus("");
  } catch (error) {
    setHistoryStatus(error.message || "History could not be loaded.");
  }
}

async function showHistoryRecord(id, token) {
  if (!historyDetail || !id) return;
  const headers = {};
  if (token) headers["X-AutoRCA-Token"] = token;
  try {
    const response = await fetch(`/api/history/${encodeURIComponent(id)}`, { headers });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || `The server answered ${response.status}.`);
    historyDetail.hidden = false;
    historyDetail.textContent = JSON.stringify(payload.record || {}, null, 2);
  } catch (error) {
    setHistoryStatus(error.message || "That history record could not be loaded.");
  }
}

// Presentation only: mark a source field once a file is chosen.
form.querySelectorAll('input[type="file"]').forEach((input) => {
  input.addEventListener("change", () => {
    const field = input.closest(".source");
    if (!field) return;
    const has = Boolean(input.files && input.files.length > 0);
    field.classList.toggle("has-file", has);
    let chip = field.querySelector(".source__file");
    if (has && !chip) { chip = document.createElement("span"); chip.className = "source__file"; field.querySelector(".source__head").append(chip); }
    if (chip) chip.textContent = has ? input.files[0].name : "";
  });
});

if (historyRefresh) {
  historyRefresh.addEventListener("click", () => loadHistory());
}

const reportSummary = document.querySelector("#report-summary");
const reportStatus = document.querySelector("#report-status");
const reportRefresh = document.querySelector("#report-refresh");

function setReportStatus(message) {
  if (!reportStatus) return;
  reportStatus.hidden = !message;
  reportStatus.textContent = message || "";
}

async function loadReport() {
  if (!reportSummary) return;
  const headers = {};
  const effective = currentToken();
  if (effective) headers["X-AutoRCA-Token"] = effective;
  try {
    const response = await fetch("/api/report", { headers });
    if (response.status === 404) {
      reportSummary.replaceChildren();
      setReportStatus("Diagnosis metrics are not enabled on this server.");
      return;
    }
    if (!response.ok) throw new Error("Report could not be loaded.");
    const payload = await response.json();
    const report = payload.report || {};
    setReportStatus("");
    reportSummary.replaceChildren();
    const kpis = document.createElement("div");
    kpis.className = "kpis"; kpis.style.marginTop = "16px";
    const pct = (v) => v == null ? "—" : `${(v * 100).toFixed(0)}%`;
    const median = report.median_duration_ms == null ? "—"
      : report.median_duration_ms >= 1000
        ? `${(report.median_duration_ms / 1000).toFixed(1)}s`
        : `${report.median_duration_ms}ms`;
    [["Analyses", report.total_analyses ?? 0],
     ["Diagnosed", pct(report.diagnosis_rate)],
     ["Abstained honestly", pct(report.abstention_rate)],
     ["Median duration", median]].forEach(([label, value]) => {
      const card = document.createElement("div"); card.className = "kpi";
      const v = document.createElement("div"); v.className = "v"; v.textContent = String(value);
      const k = document.createElement("div"); k.className = "k"; k.textContent = label;
      card.append(v, k); kpis.append(card);
    });
    reportSummary.append(kpis);
    const top = Array.isArray(report.top_failure_types) ? report.top_failure_types : [];
    if (top.length) {
      const section = document.createElement("div"); section.className = "section";
      const h = document.createElement("h3"); h.textContent = "Top failure types";
      const bars = document.createElement("div"); bars.className = "bars";
      const max = Math.max(...top.map((i) => i.count || 0), 1);
      top.forEach((item) => {
        const row = document.createElement("div"); row.className = "bar-row";
        const label = document.createElement("span"); label.textContent = item.failure_type_id;
        const track = document.createElement("div"); track.className = "bar-track";
        const fill = document.createElement("i");
        fill.style.width = `${Math.round(((item.count || 0) / max) * 100)}%`;
        track.append(fill);
        const count = document.createElement("b"); count.textContent = String(item.count);
        row.append(label, track, count); bars.append(row);
      });
      section.append(h, bars); reportSummary.append(section);
    }
    const recurring = Array.isArray(report.recurring_failure_types)
      ? report.recurring_failure_types : [];
    if (recurring.length) {
      const section = document.createElement("div"); section.className = "section";
      const h = document.createElement("h3"); h.textContent = "Recurring failures";
      section.append(h);
      recurring.forEach((item) => {
        const card = document.createElement("div"); card.className = "seen";
        const title = document.createElement("h4");
        title.textContent = `↻ ${item.failure_type_id} — ${item.count} times`;
        const detail = document.createElement("p");
        detail.textContent =
          `trend ${item.trend} · first ${String(item.first_seen || "").slice(0, 10)}` +
          ` · last ${String(item.last_seen || "").slice(0, 10)}` +
          ". Fix steps are attached to each diagnosis.";
        card.append(title, detail); section.append(card);
      });
      reportSummary.append(section);
    }
    if (report.estimated_time_saved) {
      const note = document.createElement("p"); note.className = "hint";
      note.style.marginTop = "14px";
      note.textContent =
        `Estimated time saved: ${report.estimated_time_saved.estimated_minutes_saved} minutes` +
        " (estimate from owner-configured baseline; not measured)";
      reportSummary.append(note);
    }
  } catch (error) {
    setReportStatus(error.message || "Report could not be loaded.");
  }
}

if (reportRefresh) {
  reportRefresh.addEventListener("click", () => loadReport());
}
if (storedToken() || fragmentToken) {
  loadHistory();
}

const githubStatus = document.querySelector("#github-status");
const githubRuns = document.querySelector("#github-runs");
function setGithubStatus(message) {
  if (!githubStatus) return;
  githubStatus.hidden = !message;
  githubStatus.textContent = message || "";
}
async function githubFetch(path, options) {
  const headers = { "Content-Type": "application/json" };
  const token = currentToken();
  if (token) headers["X-AutoRCA-Token"] = token;
  const response = await fetch(path, { ...options, headers });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `The server answered ${response.status}.`);
  return payload;
}
async function diagnoseGithub(repo, runId) {
  setGithubStatus("Collecting the failed run log with gh and diagnosing…");
  try {
    const payload = await githubFetch("/api/github/diagnose", {
      method: "POST",
      body: JSON.stringify(repo ? { repo, run_id: runId } : { url: runId }),
    });
    if (payload.message) { setGithubStatus(payload.message); return; }
    setGithubStatus("");
    render(payload);
  } catch (error) {
    setGithubStatus(error.message || "Diagnosis could not run.");
  }
}
const githubListButton = document.querySelector("#github-list");
if (githubListButton) githubListButton.addEventListener("click", async () => {
  const repo = String(form.github_repo.value || "").trim();
  if (!repo) { setGithubStatus("Enter owner/repository first."); return; }
  setGithubStatus("Listing recent failed runs…");
  try {
    const payload = await githubFetch(`/api/github/runs?repo=${encodeURIComponent(repo)}`, { method: "GET" });
    githubRuns.replaceChildren();
    const runs = Array.isArray(payload.runs) ? payload.runs : [];
    if (!runs.length) setGithubStatus("No recent failed runs for this repository.");
    runs.forEach((run, index) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "run";
      const x = document.createElement("span"); x.className = "x"; x.textContent = "✕";
      const main = document.createElement("span");
      const bold = document.createElement("b");
      bold.textContent = `${run.workflow || "workflow"} · run ${run.run_id}`;
      const small = document.createElement("small");
      small.textContent = `${String(run.created_at || "").slice(0, 10)} · ${run.title || ""} · failure`;
      main.append(bold, small);
      const go = document.createElement("span");
      go.className = "go"; go.textContent = "Diagnose →";
      row.append(x, main, go);
      row.addEventListener("click", () => diagnoseGithub(payload.repo, run.run_id));
      githubRuns.append(row);
    });
    if (runs.length) setGithubStatus("Pick a failed run to diagnose it.");
  } catch (error) {
    setGithubStatus(error.message || "Runs could not be listed.");
  }
});
const githubDiagnoseButton = document.querySelector("#github-diagnose");
if (githubDiagnoseButton) githubDiagnoseButton.addEventListener("click", () => {
  const repo = String(form.github_repo.value || "").trim();
  const run = String(form.github_run.value || "").trim();
  if (!run) { setGithubStatus("Paste a run URL or run id first."); return; }
  if (run.startsWith("http")) diagnoseGithub("", run);
  else if (repo) diagnoseGithub(repo, run);
  else setGithubStatus("Enter owner/repository with the run id, or paste the full run URL.");
});

const autoButton = document.querySelector("#auto-analyze");
const autoStatus = document.querySelector("#auto-status");
const autoSources = document.querySelector("#auto-sources");
function setAutoStatus(message) {
  if (!autoStatus) return;
  autoStatus.hidden = !message;
  autoStatus.textContent = message || "";
}
if (autoButton) autoButton.addEventListener("click", async () => {
  const target = String(form.auto_target.value || "").trim();
  if (!target) { setAutoStatus("Enter a local path or owner/repository first."); return; }
  setAutoStatus("Collecting GitHub, Docker, Kubernetes and local evidence…");
  try {
    const payload = await githubFetch("/api/auto-analyze", {
      method: "POST",
      body: JSON.stringify({ target, environment: form.environment.value }),
    });
    renderSourceCards(autoSources, payload.auto_sources);
    if (payload.message) { setAutoStatus(payload.message); return; }
    const decision = payload.deterministic || {};
    setAutoStatus(payload.auto_message ||
      (decision.status === "diagnosed"
        ? "Diagnosis complete — see the decision panel."
        : "AutoRCA abstained — see why in the decision panel."));
    render(payload);
  } catch (error) {
    setAutoStatus(error.message || "Auto analysis could not run.");
  }
});

function render(payload) {
  const decision = payload.deterministic || {};
  const explanation = payload.final_rca || null;
  const confidence = typeof decision.confidence === "number" ? decision.confidence : null;

  text("#incident-id", decision.analysis_id);
  text("#header-analysis-id", decision.analysis_id);
  const ft = (decision.fix_suggestion && decision.fix_suggestion.failure_type_id)
    || decision.failure_type_id || null;
  text("#failure-type", ft || "—");
  text("#cause-sub", decision.status === "diagnosed"
    ? `${ft ? ft + " · " : ""}Deterministic decision from the evidence below.`
    : "Abstained honestly — the evidence was not enough to name a cause.");
  text("#footer-analysis-id", decision.analysis_id);
  text("#environment-badge", String(decision.environment || "—").toUpperCase());
  text("#root-cause", decision.root_cause ? humanize(decision.root_cause)
    : decision.status === "abstained" ? "Abstained — no root cause named"
    : "No root cause above the threshold");
  const abstentionBlock = document.querySelector("#abstention-block");
  if (abstentionBlock) {
    const abstained = decision.status && decision.status !== "diagnosed";
    abstentionBlock.hidden = !abstained;
    if (abstained) {
      text("#abstention-summary",
        `Status: ${decision.status}` +
        (decision.reason_code ? ` (${decision.reason_code})` : "") +
        (decision.detail ? ` — ${decision.detail}` : ""));
      const box = document.querySelector("#abstention-sources");
      renderSourceCards(box, payload.auto_sources);
      (Array.isArray(payload.auto_github_runs) ? payload.auto_github_runs : [])
        .forEach((run) => {
          const row = document.createElement("div");
          row.className = "evidence";
          row.textContent = `GitHub run ${run.run_id}: ${run.outcome}` +
            (run.reason_code ? ` (${run.reason_code})` : "");
          box.append(row);
        });
    }
  }
  text("#confidence-value", confidence === null ? "—" : confidence.toFixed(2));
  text("#severity", decision.severity ? String(decision.severity).toUpperCase() : "—");
  const sevNode = document.querySelector("#severity");
  if (sevNode) sevNode.className =
    decision.severity === "high" ? "sev-high"
    : decision.severity === "medium" ? "sev-medium" : "";
  text("#commit-sha", decision.commit_sha ? String(decision.commit_sha).slice(0, 12) : "—");
  text("#repository", decision.repository);

  const meter = document.querySelector("#confidence-meter");
  if (meter) {
    meter.style.width = "0%";
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        meter.style.width = `${confidence === null ? 0 : Math.max(0, Math.min(1, confidence)) * 100}%`;
      });
    });
  }

  const evidence = document.querySelector("#evidence-list");
  evidence.replaceChildren();
  const items = Array.isArray(decision.evidence) ? decision.evidence : [];
  if (items.length === 0) {
    const row = document.createElement("div");
    row.className = "evidence--empty";
    row.textContent = "No evidence matched the classification rules in this input.";
    evidence.append(row);
  } else {
    items.forEach((item, index) => {
      const row = document.createElement("div");
      row.className = "ev";
      row.style.animationDelay = `${index * 90}ms`;
      const title = document.createElement("h4");
      title.textContent = SOURCE_LABELS[item.source] || item.source || "Evidence";
      row.append(title);
      if (item.raw_reference) {
        const code = document.createElement("code");
        code.textContent = item.raw_reference;
        row.append(code);
      }
      const meta = document.createElement("small");
      meta.textContent = `Supporting observation · source: ${item.source || "—"}` +
        (item.id ? ` · ${item.id}` : "");
      row.append(meta);
      evidence.append(row);
    });
  }

  const suggestion = decision.fix_suggestion || null;
  const fixBlock = document.querySelector("#fix-suggestion-block");
  if (fixBlock) {
    const steps = suggestion && Array.isArray(suggestion.steps) ? suggestion.steps : [];
    fixBlock.hidden = steps.length === 0;
    const list = document.querySelector("#fix-suggestion-steps");
    list.replaceChildren();
    steps.forEach((step) => {
      const item = document.createElement("li");
      item.textContent = step;
      list.append(item);
    });
    text("#fix-suggestion-note", suggestion ? suggestion.note : "");
  }

  const memory = decision.incident_memory || null;
  const memoryBlock = document.querySelector("#incident-memory-block");
  if (memoryBlock) {
    memoryBlock.hidden = !memory;
    if (memory) {
      const names = Array.isArray(memory.matched_evidence_names)
        ? memory.matched_evidence_names.join(", ") : "";
      text("#incident-memory-summary",
        `Diagnosed ${memory.count} time(s) before` +
        (names ? ` (matched: ${names})` : "") +
        (memory.last_seen ? `; last ${String(memory.last_seen).slice(0, 10)}.` : "."));
      text("#incident-memory-resolution",
        memory.last_resolution
          ? `Last resolution: ${memory.last_resolution}` : "");
    }
  }

  const aiContent = document.querySelector("#ai-content");
  const aiUnavailable = document.querySelector("#ai-unavailable");
  const hasExplanation = Boolean(explanation && explanation.explanation);

  aiContent.hidden = !hasExplanation;
  aiUnavailable.hidden = hasExplanation;
  text("#ai-heading", hasExplanation ? "What happened, and what to do" : "Model explanation not generated");

  if (hasExplanation) {
    text("#explanation", explanation.explanation.summary);
    text("#reasoning", explanation.explanation.reasoning);
    text("#fix-description", explanation.fix && explanation.fix.description);

    const steps = document.querySelector("#fix-steps");
    steps.replaceChildren();
    ((explanation.fix && explanation.fix.steps) || []).forEach((step) => {
      const item = document.createElement("li");
      item.textContent = step;
      steps.append(item);
    });
  } else {
    text("#llm-error", payload.llm_error || "");
  }

  emptyState.hidden = true;
  results.hidden = false;
  results.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Scenario tabs: presentation only, same fields and endpoints.
(function () {
  const tabs = [...document.querySelectorAll(".tab[data-tab]")];
  if (!tabs.length) return;
  const panels = tabs.map((tab) => document.querySelector(`#panel-${tab.dataset.tab}`));
  function select(tab, focus) {
    tabs.forEach((item, index) => {
      const active = item === tab;
      item.setAttribute("aria-selected", active ? "true" : "false");
      item.tabIndex = active ? 0 : -1;
      if (panels[index]) {
        panels[index].hidden = !active;
        panels[index].classList.toggle("active", active);
      }
    });
    if (focus) tab.focus();
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => select(tab, false));
    tab.addEventListener("keydown", (event) => {
      let next = null;
      if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
      if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
      if (event.key === "Home") next = tabs[0];
      if (event.key === "End") next = tabs[tabs.length - 1];
      if (next) { event.preventDefault(); select(next, true); }
    });
  });
})();
