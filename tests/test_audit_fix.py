"""Audit-fix contract: image drift, docs, fd close, overall budgets."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_copies_drift_package():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"(?m)^COPY drift/ drift/$", dockerfile)


def test_auto_and_endpoints_documented():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    runbook = (ROOT / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")
    for needle in ("Auto Analyze", "/api/auto-analyze", "/api/github/runs",
                   "/api/github/diagnose", "/api/report"):
        assert needle in readme, needle
        assert needle in runbook, needle


def test_changelog_unreleased_complete():
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased = changelog.split("## [0.3.0]")[0]
    for needle in ("PR diagnosis comment", "Diagnosis metrics",
                   "Fix suggestion", "Recurrence", "GitHub web",
                   "Auto Analyze", "scenario tabs", "drift"):
        assert needle.lower() in unreleased.lower(), needle


def test_auto_open_dir_fd_is_closed():
    web = (ROOT / "web_app.py").read_text(encoding="utf-8")
    assert "os.close(_request_policy(self.settings).open_dir(expanded).fd)" in web


def test_github_collect_overall_timeout(monkeypatch):
    from collectors import ci_collect

    calls = []

    def fake(timeout, *args):
        calls.append(timeout)
        if "--json" in args and "status,conclusion,workflowName" in args:
            return subprocess.CompletedProcess(
                args, 0, stdout='{"conclusion": "failure"}', stderr="")
        return subprocess.CompletedProcess(
            args, 0, stdout="job\tstep\tboom\n", stderr="")

    monkeypatch.setattr(ci_collect, "_gh_timed", fake)
    conclusion, text = ci_collect.collect_log_text(
        "owner/repo", "123", timeout=5)
    assert conclusion == "failure" and "boom" in text
    assert calls and all(0 < t <= 5 for t in calls)


def test_collect_auto_budget_exhausted_is_honest():
    from collectors.auto_collect import collect_auto

    sources, statuses = collect_auto(
        github_repo="owner/repo", budget_seconds=0)
    assert sources == {}
    assert statuses
    assert all(s["state"] == "unavailable" for s in statuses)
    assert any("budget" in s["detail"] for s in statuses)


def test_cleanup_targets_gone():
    for rel in ("docker.log", "models", "attached_assets", ".agents",
                ".replit"):
        assert not (ROOT / rel).exists(), rel
    # demo_run.py deliberately kept pending owner decision.
    assert (ROOT / "demo_run.py").exists()
