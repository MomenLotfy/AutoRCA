"""GitHub web integration: validation, injection, mocked gh, UI contract."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from collectors import ci_collect
from collectors.ci_collect import parse_run_url, validate_repo, validate_run_id

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("repo", ["owner/repo", "a/b", "Org-1/repo.name_2"])
def test_valid_repo(repo):
    assert validate_repo(repo) == repo


@pytest.mark.parametrize("repo", [
    "", "owner", "owner/repo/extra", "-owner/repo", "owner/-repo",
    "owner/repo;rm -rf /", "owner/$(id)", "owner/re po", "../etc",
    "owner/..", "owner/.", "--repo/x", "owner/repo\n--json", None, 42,
    "owner/repo|cat", "o wner/repo", "-x/y",
])
def test_injection_repo_rejected(repo):
    with pytest.raises(ValueError):
        validate_repo(repo)


@pytest.mark.parametrize("run", ["0", "-1", "12a", "1;id", "--log", "", None, True, "1 2"])
def test_injection_run_rejected(run):
    with pytest.raises(ValueError):
        validate_run_id(run)


def test_run_url_strict():
    assert parse_run_url(
        "https://github.com/Owner/repo/actions/runs/12345") == ("Owner/repo", "12345")
    for bad in ["http://github.com/o/r/actions/runs/1",
                "https://evil.com/o/r/actions/runs/1",
                "https://github.com.evil.com/o/r/actions/runs/1",
                "https://github.com/o/r/actions/runs/abc",
                "https://github.com/o/r/issues/1",
                "javascript:alert(1)"]:
        with pytest.raises(ValueError):
            parse_run_url(bad)


def _fake_gh(calls):
    def run(timeout, *args):
        calls.append((timeout, args))
        if args[:2] == ("run", "list"):
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([
                {"databaseId": 99, "workflowName": "CI", "displayTitle": "fix",
                 "headBranch": "main", "conclusion": "failure",
                 "createdAt": "2027-01-01T00:00:00Z"},
                {"databaseId": "bad;id", "workflowName": "x"},
            ]))
        if "--json" in args:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(
                {"status": "completed", "conclusion": "failure"}))
        return SimpleNamespace(returncode=0, stderr="",
                               stdout="job\tstep\tError: Missing required environment variable: DATABASE_URL\n")
    return run


def test_list_and_collect_mocked_gh(monkeypatch):
    calls = []
    monkeypatch.setattr(ci_collect, "_gh_timed", _fake_gh(calls))
    runs = ci_collect.list_failed_runs("owner/repo")
    assert [r["run_id"] for r in runs] == ["99"]
    conclusion, text = ci_collect.collect_log_text("owner/repo", "99")
    assert conclusion == "failure" and "DATABASE_URL" in text
    # argv only: validated values are separate entries, never a shell string
    for _timeout, args in calls:
        assert all(isinstance(a, str) for a in args)
        assert "owner/repo" in args


def test_success_run_no_log(monkeypatch):
    monkeypatch.setattr(ci_collect, "_gh_timed", lambda t, *a: SimpleNamespace(
        returncode=0, stderr="", stdout=json.dumps({"conclusion": "success"})))
    assert ci_collect.collect_log_text("o/r", 5) == ("success", "")


def test_ui_contract():
    html = (ROOT / "web/static/index.html").read_text(encoding="utf-8")
    js = (ROOT / "web/static/app.js").read_text(encoding="utf-8")
    assert 'name="github_repo"' in html and 'name="github_run"' in html
    assert 'name="repo"' in html  # local repo field stays
    assert "/api/github/runs" in js and "/api/github/diagnose" in js
    assert "innerHTML" not in js.split("githubFetch")[1].split("function render")[0]


def test_web_routes_gated():
    src = (ROOT / "web_app.py").read_text(encoding="utf-8")
    assert '"/api/github/runs"' in src and '"/api/github/diagnose"' in src
    assert "_github_gate" in src and "token_matches" in src
