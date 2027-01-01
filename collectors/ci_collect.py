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
# Strict web-facing validation (github-web wave). Owner/repo/run values
# reach gh only as separate argv entries after these fullmatches, so
# shell metacharacters, leading dashes (flag injection), whitespace and
# path traversal can never reach the subprocess.
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_REPO_NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}")
_RUN_ID = re.compile(r"[1-9][0-9]{0,19}")
_RUN_PATH = re.compile(
    r"/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)"
    r"/([A-Za-z0-9_.-]{1,100})/actions/runs/([1-9][0-9]{0,19})(?:/.*)?"
)
MAX_LOG_BYTES = 8 * 1024 * 1024


def validate_repo(value) -> str:
    """Return owner/name or raise ValueError. No coercion."""
    if not isinstance(value, str):
        raise ValueError("repo must look like owner/name")
    value = value.strip()
    owner, sep, name = value.partition("/")
    if (not sep or "/" in name or not _OWNER.fullmatch(owner)
            or not _REPO_NAME.fullmatch(name) or name in {".", ".."}
            or name.startswith("-") or owner.startswith("-")):
        raise ValueError("repo must look like owner/name")
    return f"{owner}/{name}"


def validate_run_id(value) -> str:
    if isinstance(value, bool):
        raise ValueError("run id must be a positive number")
    if isinstance(value, int):
        value = str(value)
    if not isinstance(value, str) or not _RUN_ID.fullmatch(value.strip()):
        raise ValueError("run id must be a positive number")
    return value.strip()


def parse_run_url(value) -> tuple[str, str]:
    """Strict https://github.com/owner/repo/actions/runs/<id> only."""
    from urllib.parse import urlparse
    if not isinstance(value, str):
        raise ValueError("give a GitHub Actions run URL")
    parsed = urlparse(value.strip())
    if parsed.scheme != "https" or parsed.netloc != "github.com":
        raise ValueError("give a GitHub Actions run URL on github.com")
    match = _RUN_PATH.fullmatch(parsed.path)
    if not match:
        raise ValueError("give a GitHub Actions run URL")
    repo = validate_repo(f"{match.group(1)}/{match.group(2)}")
    return repo, validate_run_id(match.group(3))


def _gh_timed(timeout, *args):
    return subprocess.run(["gh", *args], capture_output=True, text=True,
                          errors="replace", timeout=timeout)


def list_failed_runs(repo: str, limit: int = 20, timeout: float = 30) -> list:
    """Recent failed runs via the user's gh, read-only, whitelisted."""
    repo = validate_repo(repo)
    limit = max(1, min(int(limit), 30))
    result = _gh_timed(
        max(0.1, min(30, timeout)), "run", "list", "--repo", repo, "--status", "failure",
        "--limit", str(limit), "--json",
        "databaseId,workflowName,conclusion,status,createdAt,headBranch,displayTitle",
    )
    if result.returncode != 0:
        raise RuntimeError(redact_text(result.stderr.strip())
                           or "gh run list failed (is gh installed and logged in?)")
    rows = json.loads(result.stdout)
    runs = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        try:
            run_id = validate_run_id(row.get("databaseId"))
        except ValueError:
            continue
        runs.append({
            "run_id": run_id,
            "workflow": str(row.get("workflowName") or "")[:200],
            "title": str(row.get("displayTitle") or "")[:300],
            "branch": str(row.get("headBranch") or "")[:200],
            "conclusion": str(row.get("conclusion") or "")[:50],
            "created_at": str(row.get("createdAt") or "")[:50],
        })
    return runs


def collect_log_text(repo: str, run_id, timeout: float = 120) -> tuple[str, str]:
    """(conclusion, redacted log text in memory). Success: empty log.

    ``timeout`` is an overall budget for every gh call below.
    """
    import time as _time
    _deadline = _time.monotonic() + max(0.1, timeout)
    def _left(cap):
        left = _deadline - _time.monotonic()
        if left <= 0:
            raise TimeoutError("github collect budget exhausted")
        return min(cap, left)
    repo = validate_repo(repo)
    run_id = validate_run_id(run_id)
    base = ["run", "view", run_id, "--repo", repo]
    view = _gh_timed(_left(30), *base, "--json", "status,conclusion,workflowName")
    if view.returncode != 0:
        raise RuntimeError(redact_text(view.stderr.strip())
                           or "gh run view failed (is gh installed and logged in?)")
    info = json.loads(view.stdout)
    conclusion = str(info.get("conclusion") or info.get("status") or "")
    if conclusion == "success":
        return conclusion, ""
    log = _gh_timed(_left(90), *base, "--log-failed")
    if log.returncode != 0 or not log.stdout.strip():
        log = _gh_timed(_left(90), *base, "--log")
    if log.returncode != 0 or not log.stdout.strip():
        raise RuntimeError(redact_text(log.stderr.strip())
                           or "no logs returned for this run")
    lines = []
    for line in log.stdout.splitlines():
        parts = line.split("\t", 2)
        lines.append(parts[2] if len(parts) == 3 else line)
    text = redact_text("\n".join(lines) + "\n")
    encoded = text.encode("utf-8", "replace")
    if len(encoded) > MAX_LOG_BYTES:
        text = encoded[-MAX_LOG_BYTES:].decode("utf-8", "replace")
    return conclusion, text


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
