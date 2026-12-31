"""Collect one GitHub Actions run's failed logs with the user's gh and analyze.

    autorca ci <run-id|run-url> [--repo owner/name] [--out DIR]

Read-only: gh run view only. No token is read or stored by AutoRCA;
authentication stays with the user's gh login.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cli.main import main as autorca
from redaction import redact_text

ROOT = Path(__file__).resolve().parents[1]
_RUN_URL = re.compile(r"github\.com/([^/]+/[^/]+)/actions/runs/(\d+)")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def parse_target(value: str, repo: str | None) -> tuple[str, str | None]:
    match = _RUN_URL.search(value)
    if match:
        return match.group(2), repo or match.group(1)
    if value.isdigit():
        if repo and not _REPO.fullmatch(repo):
            raise ValueError("--repo must look like owner/name")
        return value, repo
    raise ValueError("give a numeric run id or a GitHub Actions run URL")


def _gh(*args):
    return subprocess.run(["gh", *args], capture_output=True, text=True,
                          errors="replace", timeout=120)


def collect(run_id: str, repo: str | None, out: Path) -> str:
    """Write ci_log.txt; return run conclusion. Raises on collection failure."""
    base = ["run", "view", run_id] + (["--repo", repo] if repo else [])
    view = _gh(*base, "--json", "status,conclusion,workflowName")
    if view.returncode != 0:
        raise RuntimeError(redact_text(view.stderr.strip())
                           or "gh run view failed (is gh installed and logged in?)")
    info = json.loads(view.stdout)
    conclusion = str(info.get("conclusion") or info.get("status") or "")
    if conclusion == "success":
        return conclusion
    log = _gh(*base, "--log-failed")
    if log.returncode != 0 or not log.stdout.strip():
        log = _gh(*base, "--log")
    if log.returncode != 0 or not log.stdout.strip():
        raise RuntimeError(redact_text(log.stderr.strip()) or "no logs returned for this run")
    lines = []
    for line in log.stdout.splitlines():
        parts = line.split("\t", 2)
        lines.append(parts[2] if len(parts) == 3 else line)
    (out / "ci_log.txt").write_text(redact_text("\n".join(lines) + "\n"), encoding="utf-8")
    return conclusion


def run(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="autorca-ci")
    parser.add_argument("run", help="GitHub Actions run id or run URL")
    parser.add_argument("--repo", default=None, help="owner/name (inferred from a run URL)")
    parser.add_argument("--environment", default="production",
                        choices=["local", "staging", "production"])
    parser.add_argument("--format", default="text", choices=["text", "json"])
    parser.add_argument("--out", default=None, help="Keep the evidence files in this directory.")
    args = parser.parse_args(argv)
    try:
        run_id, repo = parse_target(args.run, args.repo)
    except ValueError as error:
        print(f"[error] {error}", file=sys.stderr)
        return 64
    out = Path(args.out or tempfile.mkdtemp(prefix="autorca-ci-")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    try:
        conclusion = collect(run_id, repo, out)
    except FileNotFoundError:
        print("[error] gh is not installed; install GitHub CLI and run gh auth login",
              file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"[error] collection failed: {redact_text(str(error))}", file=sys.stderr)
        return 1
    if conclusion == "success":
        print("[info] run succeeded; there is no failure to diagnose", file=sys.stderr)
        return 2
    print(f"[info] evidence saved in {out}", file=sys.stderr)
    return autorca(["analyze", f"--repo={ROOT}", "--no-diff",
                    f"--allow-root={ROOT}", f"--allow-root={out}",
                    f"--environment={args.environment}", f"--format={args.format}",
                    f"--ci-log={out / 'ci_log.txt'}"])


if __name__ == "__main__":
    sys.exit(run())
