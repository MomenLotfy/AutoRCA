"""Post or update one AutoRCA diagnosis comment on a pull request.

Opt-in only (AUTORCA_COMMENT_ON_PR=true from the Action input
comment-on-pr). Uses the runner's gh with GH_TOKEN supplied by the
workflow; AutoRCA never reads or stores the token value itself beyond
passing the environment through to gh. The comment carries a hidden
marker so reruns update the same comment instead of spamming the PR.
"""
from __future__ import annotations

import json
import subprocess

MARKER = "<!-- autorca-diagnosis -->"


def _inline(value) -> str:
    return " ".join(str(value).split()).replace("`", "'")


def build_comment(report: dict) -> str:
    lines = [MARKER, "## AutoRCA diagnosis", ""]
    cause = report.get("root_cause")
    if report.get("status") == "diagnosed" and cause:
        lines += [
            f"**Root cause:** `{_inline(cause['label'])}` ({cause['failure_type_id']})",
            f"**Severity:** {_inline(cause['severity'])} | "
            f"**Confidence (rule weight, not a probability):** {cause['confidence']:.2f}",
            "",
            f"**Suggested check:** {_inline(cause.get('suggested_fix') or '-')}",
        ]
        suggestion = report.get("fix_suggestion") or {}
        steps = suggestion.get("steps") or []
        if steps:
            lines += ["", "**Fix suggestion (approve before applying):**"]
            lines += [f"{index}. {_inline(step)}"
                      for index, step in enumerate(steps, 1)]
        memory = report.get("incident_memory") or {}
        if memory.get("count"):
            names = ", ".join(memory.get("matched_evidence_names") or [])
            lines += ["",
                      f"**Seen before:** {memory['count']} time(s) "
                      f"(matched: {_inline(names)}; last "
                      f"{_inline(str(memory.get('last_seen') or '')[:10])})"]
            if memory.get("last_resolution"):
                lines.append(
                    f"**Last resolution:** {_inline(memory['last_resolution'])}")
    elif report.get("status") == "abstained":
        lines += [
            "**AutoRCA abstained:** the evidence was not sufficient to name a root cause.",
            f"**Reason:** `{_inline(report.get('reason_code') or 'unknown')}`",
        ]
        for step in report.get("next_steps") or []:
            lines.append(f"- Next step: {_inline(step)}")
    else:
        lines += [
            "**AutoRCA could not complete the analysis** "
            f"(`{_inline(report.get('reason_code') or report.get('status') or 'unknown')}`).",
            "This is an analysis failure, not a diagnosis and not an abstention.",
        ]
    evidence = report.get("evidence") or []
    if evidence:
        lines += ["", "**Evidence**", "", "~~~text"]
        lines += [f"{_inline(e['source'])}:{e['line']}  {_inline(e['summary'])}"
                  for e in evidence]
        lines.append("~~~")
    lines += ["", "_Deterministic engine decides, evidence justifies; "
                  "this comment updates in place on reruns._"]
    return "\n".join(lines) + "\n"


def _gh(*args, stdin=None):
    return subprocess.run(["gh", *args], input=stdin, capture_output=True,
                          text=True, errors="replace", timeout=60)


def find_existing(repo: str, pr_number: int, gh=_gh):
    """Return the id of our previous comment, or None."""
    result = gh("api", f"repos/{repo}/issues/{pr_number}/comments",
                "--paginate", "--jq",
                f'[.[] | select(.body | contains("{MARKER}")) | .id] | first // empty')
    if result.returncode != 0:
        raise RuntimeError("could not list PR comments (check pull-requests: write)")
    text = result.stdout.strip()
    return int(text) if text.isdigit() else None


def upsert_comment(repo: str, pr_number: int, body: str, gh=_gh) -> str:
    """Create or update the single marked comment. Returns 'created'/'updated'."""
    existing = find_existing(repo, pr_number, gh=gh)
    payload = json.dumps({"body": body})
    if existing is None:
        result = gh("api", f"repos/{repo}/issues/{pr_number}/comments",
                    "-X", "POST", "--input", "-", stdin=payload)
        action = "created"
    else:
        result = gh("api", f"repos/{repo}/issues/comments/{existing}",
                    "-X", "PATCH", "--input", "-", stdin=payload)
        action = "updated"
    if result.returncode != 0:
        raise RuntimeError("could not write PR comment (check pull-requests: write)")
    return action


def pr_number_from_env(env):
    """PR number from GITHUB_REF (refs/pull/N/merge) or None outside PRs."""
    ref = env.get("GITHUB_REF") or ""
    parts = ref.split("/")
    if len(parts) >= 4 and parts[0] == "refs" and parts[1] == "pull" and parts[2].isdigit():
        return int(parts[2])
    return None


def maybe_comment(report: dict, env, gh=_gh) -> str:
    """Returns a short status word; never raises for the no-op cases."""
    if (env.get("AUTORCA_COMMENT_ON_PR") or "").lower() != "true":
        return "disabled"
    pr_number = pr_number_from_env(env)
    repo = env.get("GITHUB_REPOSITORY") or ""
    if pr_number is None or "/" not in repo:
        return "no-pr-context"
    return upsert_comment(repo, pr_number, build_comment(report), gh=gh)
