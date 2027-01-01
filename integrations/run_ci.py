"""One runner for GitHub Actions, GitLab CI and Jenkins.

Inputs arrive as AUTORCA_* environment variables, never as shell text.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cli.main import main  # noqa: E402
from integrations.pr_comment import maybe_comment  # noqa: E402

FILES = {
    "AUTORCA_TRACEBACK": "--traceback", "AUTORCA_DOCKER_LOG": "--docker-log",
    "AUTORCA_DOCKER_EVENTS": "--docker-events", "AUTORCA_KERNEL_LOG": "--kernel-log",
    "AUTORCA_K8S_POD": "--k8s-pod", "AUTORCA_K8S_EVENTS": "--k8s-events", "AUTORCA_CI_LOG": "--ci-log",
}


def build_argv(env) -> list:
    repo = Path(env.get("AUTORCA_REPO") or os.getcwd()).resolve()
    argv = ["analyze", f"--repo={repo}", "--format=json", f"--allow-root={repo}",
            f"--environment={env.get('AUTORCA_ENVIRONMENT') or 'production'}"]
    if (env.get("AUTORCA_DIFF") or "true").lower() != "true":
        argv.append("--no-diff")
    for name, flag in FILES.items():
        if env.get(name):
            path = (repo / env[name]).absolute()
            argv += [f"{flag}={path}", f"--allow-root={path.parent}"]
    return argv


def _inline(value) -> str:
    return " ".join(str(value).split()).replace("`", "'")


def summary(report: dict) -> str:
    lines = ["## AutoRCA", "", f"**Status:** `{report['status']}`"]
    if report["reason_code"]:
        lines.append(f"**Reason:** `{report['reason_code']}`")
    cause = report["root_cause"]
    if cause:
        lines += [f"**Root cause:** `{cause['label']}` ({cause['failure_type_id']})",
                  f"**Severity:** {cause['severity']} | **Confidence (rule weight):** {cause['confidence']:.2f}",
                  "", f"**Suggested check:** {_inline(cause['suggested_fix'] or '-')}"]
    lines += ["", "~~~text"]
    lines += [f"{_inline(e['source'])}:{e['line']}  {_inline(e['summary'])}" for e in report["evidence"]]
    return "\n".join(lines + ["~~~", ""])


def run(env=None) -> int:
    env = os.environ if env is None else env
    target = Path(env.get("AUTORCA_REPORT") or "autorca-report.json")
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        code = main(build_argv(env))
    try:
        report = json.loads(captured.getvalue())
    except ValueError:
        print("AutoRCA produced no report; see the errors above.", file=sys.stderr)
        return code or 1
    target.write_text(captured.getvalue(), encoding="utf-8")
    print(summary(report))
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(summary(report))
    if env.get("GITHUB_OUTPUT"):
        cause = report["root_cause"] or {}
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
            handle.write(f"status={report['status']}\nreason={report['reason_code'] or ''}\n"
                         f"root-cause={cause.get('label', '')}\nreport={target.resolve()}\n")
    try:
        comment_status = maybe_comment(report, env)
    except Exception as error:  # comment failure never masks the diagnosis
        print(f"[warn] PR comment failed: {error}", file=sys.stderr)
    else:
        if comment_status not in ("disabled", "no-pr-context"):
            print(f"[info] PR diagnosis comment {comment_status}")
    if report["status"] == "diagnosed":
        return 0
    if report["status"] == "abstained":
        return 2 if (env.get("AUTORCA_FAIL_ON_ABSTAIN") or "").lower() == "true" else 0
    return code or 1


if __name__ == "__main__":
    sys.exit(run())
