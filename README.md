# AutoRCA

**Deterministic root-cause analysis for CI/CD and Kubernetes failures:
the engine decides, the evidence justifies, and the LLM only explains.**

Current version: **0.4.0** (single source: `version.py`).
Rules config: `rules-config-v12`. All failure types FT001–FT015 are
implemented.

When a pipeline or a pod fails, the hard part is rarely the fix — it is
reading hundreds of log lines to find out *which* failure you actually
have, and being sure. AutoRCA reads the evidence the failure left
behind — a traceback, a CI log, a Kubernetes pod description and its
previous container log, Docker output, test output, a git diff — and
answers one of three things:

1. **Diagnosed** — one root cause, the exact evidence that proves it,
   the rule that fired, contradicting evidence (or "none found"), the
   other candidates considered, and deterministic fix guidance.
2. **Abstained** — the evidence does not prove a root cause. The
   report says why not, and what evidence to collect next. A wrong
   diagnosis is worse than no diagnosis, so AutoRCA never guesses.
3. **Analysis failed** — the evidence itself could not be read or
   parsed. This is never disguised as an abstention.

The same inputs always produce the same result. Confidence is a
**rule weight** (for example `0.55`), never a measured probability,
and reports label it as such.

## How it works

```mermaid
flowchart LR
    A[Evidence files<br/>logs, pod JSON, events,<br/>test output, git diff] --> B[Extractors<br/>raw input to observations]
    B --> C[Correlation<br/>crash proof, OOM timing,<br/>cross-service ordering]
    C --> D[Rule engine<br/>evidence to hypotheses]
    D --> E{Decision rules<br/>evidence sufficient?}
    E -- yes --> F[One root cause<br/>+ supporting evidence]
    E -- no --> G[Abstention<br/>+ why not + next step]
    F --> H[Optional LLM<br/>explains, never decides]
    G --> H
```

- **Collectors** read real sources only: a local git diff, saved
  evidence files, or a live pod via `kubectl get` / `kubectl logs`.
  Nothing is typed into the page and nothing is fabricated.
- **Extractors** turn each source into typed observations. A fatal log
  block must end the log; anything after it means it was handled.
- **Correlation** proves context: a container log only diagnoses when
  the pod termination proves the crash (matching exit code), a kernel
  OOM line only counts for the same container within 5 seconds, and a
  cross-service bundle only claims causation with a declared
  dependency, named upstream, correct ordering, and a bounded window.
- **The rule engine** weighs evidence against versioned rules
  (`rules/rules.config.json`) and either selects one hypothesis or
  abstains under the contract in
  [docs/EVIDENCE_AND_ABSTENTION.md](docs/EVIDENCE_AND_ABSTENTION.md).
- **The LLM is optional** and downstream of the decision: it receives
  only the finished, redacted request, writes prose, and its output is
  validated. Without it you still get the full decision and
  deterministic guidance.

## What it can diagnose

| ID | Failure type | Typical evidence |
|---|---|---|
| FT001 | Missing environment variable | Fatal message naming the variable; crashed-pod proof for container logs (Python, Node, Java, Go) |
| FT002 | Missing dependency | `ModuleNotFoundError` / `Cannot find module` fatal tail + crash proof |
| FT003 | Port conflict | `EADDRINUSE` / address-in-use fatal shape, no recovery after it |
| FT004 | Import error | `cannot import name X from Y` with resolved absolute path, exactly one, at the tail |
| FT005 | Docker build failure | Final `failed to solve` line; abstains if a more precise cause marker is present |
| FT006 | Test failure | pytest summary tail; failed count equals distinct `FAILED` nodeids; no collection/setup errors |
| FT007 | Failing liveness probe | Probe-failure evidence with pod state |
| FT008 | Missing required input/secret | GitHub Actions tail: `Input required and not supplied: NAME` (the message cannot distinguish secret from plain input, and the report says so) |
| FT009 | Dependency unreachable | Connection-refused fatal tail + crash proof |
| FT010 | Permission denied | Permission-denied fatal shape (Java needs the exact suffix) |
| FT011 | Container OOM | `OOMKilled` termination; optional kernel correlation for the same container |
| FT012 | Image pull failure | `ImagePullBackOff` / `ErrImagePull` with events |
| FT013 | Missing ConfigMap or Secret | Referenced object or key missing in pod events |
| FT014 | Bad command | Container cannot execute its command, exact reason |
| FT015 | Unschedulable pod | `FailedScheduling` with reasons |

Symptom types (FT005, FT006) claim only what the evidence proves —
"the build failed at this step", "these tests failed" — never why.
The full evidence standard and abstention cases for every type are in
[docs/EVIDENCE_AND_ABSTENTION.md](docs/EVIDENCE_AND_ABSTENTION.md).

## Quick start

### CLI

```bash
git clone https://github.com/MomenLotfy/AutoRCA.git
cd AutoRCA
./install.sh
autorca analyze --repo /path/to/repo --environment production \
  --traceback failure.txt
```

The checkout is the installation; upgrading is `git pull`. A
Kubernetes pod, collected for you (needs kubectl access):

```bash
autorca k8s my-pod -n production
```

Saved evidence files, machine-readable output:

```bash
autorca analyze --repo /path/to/repo --environment production \
  --k8s-pod pod.json --docker-log previous.log --format json
```

Every flag is explained in
[docs/OPTIONS_REFERENCE.md](docs/OPTIONS_REFERENCE.md). Exit codes:
`0` diagnosed, `2` abstained, `1` analysis failed, `3` unsupported
platform, `64` usage error — so a pipeline can fail, warn, or continue
based on the verdict.

### Pre-deploy drift check

Before deploying, compare the declared config with what is
actually running — image tag, replicas, ports, env names,
Secret/ConfigMap references, resource limits — read-only, and
without ever reading env or secret values (names only):

```bash
autorca drift --declared deployment.yaml --live -n production --fail-on-drift
autorca drift --declared compose.yaml --actual docker-inspect.json --format json
```

Findings carry evidence and an evidence weight (a rule weight,
not a probability). Checks that cannot be verified from the
evidence given are listed as unverified and abstain (exit 2)
instead of silently matching; `--fail-on-drift` makes medium
or high drift fail a CI gate (exit 1). Full contract and scope
limits: [docs/DRIFT.md](docs/DRIFT.md). Sample pair:
`examples/drift-declared.yaml` vs `examples/drift-actual.yaml`.

### Beyond the diagnosis

Everything below is opt-in and off by default; none of it changes
the deterministic decision.

- **Fix suggestion** — every diagnosed report (text, JSON, bundle,
  web, PR comment) carries deterministic, evidence-specific fix
  steps. `--suggest-fix` adds patch-like guidance with explicit
  placeholder values only where that is safe. A human must approve
  before applying anything; AutoRCA never applies a fix, and an
  abstention carries no suggestion.
- **PR diagnosis comment** — the GitHub Action input
  `comment-on-pr: "true"` (default off) posts one self-updating
  comment on the pull request with the root cause or the honest
  abstention, evidence, rule weight, fix steps, and next step.
  It needs `pull-requests: write` on that job; outside a PR it is
  a no-op, and a comment failure never masks the diagnosis.
- **Diagnosis metrics and report** — with `AUTORCA_METRICS_DIR`
  set, each analysis records one whitelisted line (time, duration,
  outcome, failure type, source kinds, environment; no raw
  evidence). `autorca report [--days N]` aggregates counts,
  diagnosis/abstention rates, median duration, top failure types,
  and recurring failure types (diagnosed at least twice, with
  trend and fix steps). Estimated time saved appears only with an
  owner-configured `--baseline-minutes` and is labeled an estimate,
  never a measurement. The web UI shows the same summary when
  metrics are enabled.
- **Incident memory** — with `AUTORCA_MEMORY_DIR` set, each
  diagnosed incident records a whitelisted fingerprint (failure
  type, source kinds, environment, key evidence names only) plus
  an optional owner resolution (`--resolution "..."` or
  `autorca remember`). A later diagnosis with the same failure
  type and an overlapping evidence name reports how many times it
  was seen before and the last recorded resolution — in the CLI
  report, JSON, PR comment, and web UI. No match or abstention:
  nothing is claimed.
- **Auto-collect** — `autorca ci <run-id|url>` and
  `autorca k8s <pod>` fetch the evidence read-only (via your `gh`
  / `kubectl`) and diagnose it in one command.

### Example

Real recorded incident from the evaluation corpus (a Node pod that
crashed on a missing environment variable):

```bash
autorca analyze --repo "$PWD" --environment production --no-diff \
  --k8s-pod evaluation/corpus/incidents/INC-FT001-10/pod.json \
  --docker-log evaluation/corpus/incidents/INC-FT001-10/previous.log
```

```text
Root Cause Analysis
----------------------------------------

Root Cause: Missing environment variable (FT001)
  A required environment variable is missing at runtime.
Confidence (rule weight, not a probability): 0.55
Severity: high

Supporting Evidence:
  [+] Docker output -- rule CR022
      Error: Missing required environment variable: DATABASE_URL

Contradicting Evidence:
  None found.

Next Step:
  Restore the missing environment variable and redeploy the service.
  [Deterministic guidance for FT001]

Extraction: 6 completed, 13 skipped, 0 failed
```

### Web UI

The web server refuses to start without allowed roots and a token —
even on loopback:

```bash
AUTORCA_ALLOWED_ROOTS=/path/to/evidence python3 web_app.py
# http://127.0.0.1:5000
```

The UI has four scenario tabs. **Auto Analyze** takes one local repository path or `owner/repository` and collects evidence read-only from GitHub (recent failed runs via your `gh`), Docker, Kubernetes, and known local evidence files, reporting each source as collected or unavailable with an honest reason; unrelated containers/pods are ignored, and older failed runs are tried when the latest abstains. The **GitHub** tab lists recent failed runs or diagnoses a pasted run URL/id; no GitHub token is entered, read, or stored. **Manual evidence** and **Report & history** cover the fields and summaries below. API endpoints (all behind the same token/Host/Origin/rate-limit checks): `POST /api/auto-analyze`, `GET /api/github/runs`, `POST /api/github/diagnose`, `GET /api/report`, plus `POST /api/analyze` and `GET /api/history`.

In the UI you point at evidence files by path or upload them
(in-memory only, never written to disk); the repo field is optional
when evidence files are supplied. The decision panel shows the
evidence, the deterministic fix suggestion, and — when incident
memory is enabled — whether this failure was seen before and its
last recorded resolution. A diagnosis-report panel summarizes the
opt-in metrics (counts, rates, top and recurring failure types)
when `AUTORCA_METRICS_DIR` is set. Investigation history is opt-in
(`AUTORCA_HISTORY_DIR`), stores redacted summaries only, and is off by
default. Operating it — token sources and rotation, limits,
troubleshooting — is covered in [docs/RUNBOOK.md](docs/RUNBOOK.md).

### Docker

```bash
docker run --rm ghcr.io/momenlotfy/autorca:0.4.0 --version
```

The image is published to GHCR on each release tag
(`ghcr.io/momenlotfy/autorca:<version>`); pin by digest in
production. The default mode is the one-shot CLI over saved files;
the web UI runs by overriding the entrypoint, with the same mandatory
token and allowed roots and no baked-in defaults. There is no kubectl
in the image, by design: live collection needs cluster credentials,
which belong on your machine, not in a published image. Details in
[docs/RUNBOOK.md](docs/RUNBOOK.md).

### GitHub Action

```yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 2}
- if: failure()
  uses: MomenLotfy/AutoRCA@main   # pin to a commit SHA in production
  with:
    k8s-pod: pod.json
```

Outputs: `status`, `reason`, `root-cause`, `report`. An abstention
does not fail the job unless `fail-on-abstain: "true"`. GitLab and
Jenkins templates exist under `integrations/` but are not tested on a
real runner yet; do not rely on them as proven.

## Configuration

The variables you are most likely to meet; the full list is in
[docs/OPTIONS_REFERENCE.md](docs/OPTIONS_REFERENCE.md).

| Variable | Meaning |
|---|---|
| `AUTORCA_ALLOWED_ROOTS` | **Mandatory for the web server**: colon-separated existing directories; any path outside them is refused. |
| `AUTORCA_WEB_TOKEN` / `AUTORCA_WEB_TOKEN_FILE` | Web access token, explicit or from a `0600` file; otherwise one is generated to a `0600` file and only its path is printed. |
| `AUTORCA_HISTORY_DIR` | Opt-in redacted investigation history (last 200 records). |
| `AUTORCA_METRICS_DIR` | Opt-in local diagnosis metrics for `autorca report` (whitelisted fields only). |
| `AUTORCA_MEMORY_DIR` | Opt-in local incident memory: seen-before count and last resolution. |
| `AUTORCA_MAX_FILE_BYTES` | Per-file read cap (default 8 MiB, hard ceiling 64 MiB). |
| `AUTORCA_LLM_MODEL` / `AUTORCA_LLM_API_KEY` / `AUTORCA_LLM_BASE_URL` | Optional LLM explanation (`--llm`); OpenAI-compatible gateways supported. |

File access is policy-checked everywhere: reads stay inside allowed
roots, refusals are uniform (no existence oracle), uploads are capped
and never touch disk, and secrets are redacted before reporting. See
[docs/SECURITY_FILE_ACCESS.md](docs/SECURITY_FILE_ACCESS.md).

## Evaluation

Quality is measured, not asserted:

- **Corpus**: 74 incidents under `evaluation/corpus/` — real
  recordings from kind labs and GitHub Actions, plus hand-shaped
  fixtures labeled as such. Decoys (handled/passing evidence that
  looks like a failure) and abstain cases are first-class.
- **Gate**: `python -m evaluation.gate` fails on any diff from the
  recorded baseline. False diagnoses on the corpus: zero. Incorrect
  abstentions are measured and published, not hidden.
- **Labs**: 15 language scenarios (Node/Java/Go/Python) and 8 hard
  scenarios on a real kind cluster, including correct abstentions;
  both must finish with 0 wrong diagnoses.
- **Performance**: dated measurements in
  [docs/PERFORMANCE.md](docs/PERFORMANCE.md), from one machine, labeled
  as such.

Not yet measured, and therefore not claimed: an independent test on
real production failures from outside the corpus, GitLab/Jenkins on
real runners, and AWS/metrics/database sources. See
[docs/EVALUATION.md](docs/EVALUATION.md).

## Limitations

- Evidence in, verdict out: AutoRCA does not watch your cluster, page
  you, or fix anything. It makes the first diagnosis fast and
  auditable.
- Narrow on purpose: an ambiguous crash (a bare `NullPointerException`,
  a handled error, a log that merely mentions a variable) abstains.
  Wording variants are added only with their own recordings.
- FT006 understands pytest output; other test frameworks are not
  claimed. FT008 understands the GitHub Actions shape only.
- The cross-service bundle is CLI-only today; web bundle input is
  deferred.

## Documentation

Start at [docs/README.md](docs/README.md):

- [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — what it does, who it
  helps, first analysis in each interface.
- [docs/DRIFT.md](docs/DRIFT.md) — pre-deploy drift detection:
  declared vs actual, evidence and abstention rules, CI gate.
- [docs/OPTIONS_REFERENCE.md](docs/OPTIONS_REFERENCE.md) — every CLI
  flag, web field, environment variable, Action input/output, and
  exit code.
- [docs/SCENARIOS.md](docs/SCENARIOS.md) — detailed worked scenarios.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how the engine works
  inside.
- [docs/EVIDENCE_AND_ABSTENTION.md](docs/EVIDENCE_AND_ABSTENTION.md) —
  the evidence standard for FT001–FT015.
- [docs/EVALUATION.md](docs/EVALUATION.md) — corpus, baseline, gate,
  labs.
- [docs/FAQ.md](docs/FAQ.md) — common questions, honest limitations.
- [docs/RUNBOOK.md](docs/RUNBOOK.md) — operating the web server and
  image.
- [docs/RELEASING.md](docs/RELEASING.md) and
  [CHANGELOG.md](CHANGELOG.md) — versioning, releases, changes.
- [docs/adr/](docs/adr/) — architecture decision records.

## Contributing

Recordings first, diagnosis code second: a new failure shape starts
as real recorded evidence, then positive and negative tests, then the
rule. Corpus fixture flips and baseline transitions are separate,
explicit commits so every behavior change stays attributable. Run
`python -m pytest -q` and `python -m evaluation.gate` before proposing
a change; the gate must show no diff unless the transition is the
point of the change and is documented as such.

## License

MIT — see [LICENSE](LICENSE).
