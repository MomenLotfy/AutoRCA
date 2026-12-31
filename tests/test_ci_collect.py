import json
import subprocess
from pathlib import Path

import pytest

from collectors import ci_collect


def fake_gh(conclusion="failure", log="##[error]Input required and not supplied: key\n"):
    def _gh(*args):
        if "--json" in args:
            return subprocess.CompletedProcess(args, 0, json.dumps(
                {"status": "completed", "conclusion": conclusion}), "")
        return subprocess.CompletedProcess(args, 0, log, "")
    return _gh


def test_parse_url_and_id():
    assert ci_collect.parse_target(
        "https://github.com/MomenLotfy/AutoRCA/actions/runs/123", None) == ("123", "MomenLotfy/AutoRCA")
    assert ci_collect.parse_target("456", "o/r") == ("456", "o/r")
    with pytest.raises(ValueError):
        ci_collect.parse_target("not-a-run", None)


def test_collect_failed_run_writes_redacted_log(tmp_path, monkeypatch):
    monkeypatch.setattr(ci_collect, "_gh", fake_gh(log="token=supersecretvalue123\nfailed\n"))
    assert ci_collect.collect("1", "o/r", tmp_path) == "failure"
    text = (tmp_path / "ci_log.txt").read_text()
    assert "supersecretvalue123" not in text and "failed" in text


def test_successful_run_abstains_without_log(tmp_path, monkeypatch):
    monkeypatch.setattr(ci_collect, "_gh", fake_gh(conclusion="success"))
    assert ci_collect.run(["1", "--repo", "o/r", "--out", str(tmp_path)]) == 2
    assert not (tmp_path / "ci_log.txt").exists()


def test_missing_run_fails_clearly(tmp_path, monkeypatch):
    monkeypatch.setattr(ci_collect, "_gh", lambda *a: subprocess.CompletedProcess(
        a, 1, "", "run not found"))
    assert ci_collect.run(["999", "--repo", "o/r", "--out", str(tmp_path)]) == 1


def test_gh_absent_fails_clearly(tmp_path, monkeypatch):
    def missing(*args):
        raise FileNotFoundError("gh")
    monkeypatch.setattr(ci_collect, "_gh", missing)
    assert ci_collect.run(["1", "--repo", "o/r", "--out", str(tmp_path)]) == 1


def test_failed_run_analyzes_ci_log(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ci_collect, "_gh", fake_gh())
    code = ci_collect.run(["1", "--repo", "o/r", "--out", str(tmp_path)])
    assert code == 0
    assert "missing" in capsys.readouterr().out.lower()
