"""
tests/test_cli_failure_boundary.py
-----------------------------------------------------------------------------
The CLI must never leak a traceback, a file path or a secret to the terminal,
and must exit with a distinct code per outcome class.

Covered here:
- an unexpected exception becomes one redacted line and exit 1;
- an exhausted budget exits 1 with its own message;
- cancellation exits 1, Ctrl-C exits 130;
- a real analysis creates exactly one 120 s budget and still exits 0.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import cli.main as cli_main
from engine.deadline import Cancelled, DeadlineExceeded

SECRET = "envSecretValue123456"


def _analyze_argv(repo="."):
    return ["analyze", "--repo", str(repo), "--environment", "local", "--no-diff"]


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "incident_repo"
    repo.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "test@local")
    git("config", "user.name", "Test")
    env_file = repo / ".env"
    env_file.write_text(f"DEBUG=true\nPORT=8000\nSECRET_KEY={SECRET}\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "Initial working deployment")
    env_file.write_text(f"DEBUG=true\nSECRET_KEY={SECRET}\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "Remove PORT by mistake")
    return repo


def test_unexpected_exception_is_one_redacted_line(monkeypatch, capsys, caplog):
    def _boom(*args, **kwargs):
        raise RuntimeError(f"kaboom at /srv/secret/app.py token={SECRET}")

    monkeypatch.setattr(cli_main, "run_analyze", _boom)
    with caplog.at_level("ERROR", logger="autorca.cli"):
        code = cli_main.main(_analyze_argv())

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert code == 1
    assert "Traceback" not in output
    assert "/srv/secret" not in output
    assert SECRET not in output
    assert "RuntimeError" in output
    assert len([line for line in output.splitlines() if line.strip()]) == 1

    # the detail lives in the log, not on the terminal: type + traceback
    records = [record for record in caplog.records if record.name == "autorca.cli"]
    assert records, "the failure must be logged, not swallowed"
    assert "RuntimeError" in records[-1].getMessage()
    assert records[-1].exc_info is not None


def test_deadline_exceeded_exits_one_with_its_own_message(monkeypatch, capsys):
    def _expired(*args, **kwargs):
        raise DeadlineExceeded("decision", 0.0)

    monkeypatch.setattr(cli_main, "run_analyze", _expired)
    code = cli_main.main(_analyze_argv())

    output = "".join(capsys.readouterr())
    assert code == 1
    assert "time budget" in output
    assert "Traceback" not in output


def test_cancelled_exits_one(monkeypatch, capsys):
    def _cancelled(*args, **kwargs):
        raise Cancelled("extraction")

    monkeypatch.setattr(cli_main, "run_analyze", _cancelled)
    code = cli_main.main(_analyze_argv())

    output = "".join(capsys.readouterr())
    assert code == 1
    assert "cancelled" in output.lower()
    assert "Traceback" not in output


def test_keyboard_interrupt_exits_130(monkeypatch, capsys):
    def _interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_main, "run_analyze", _interrupted)
    assert cli_main.main(_analyze_argv()) == 130
    assert "Traceback" not in "".join(capsys.readouterr())


def test_success_still_returns_zero(monkeypatch):
    monkeypatch.setattr(cli_main, "run_analyze", lambda args: 0)
    assert cli_main.main(_analyze_argv()) == 0


def test_abstention_exit_code_is_unchanged(monkeypatch):
    monkeypatch.setattr(cli_main, "run_analyze", lambda args: 2)
    assert cli_main.main(_analyze_argv()) == 2


def test_real_analysis_creates_exactly_one_budget(tmp_path, monkeypatch, capsys):
    repo = _make_repo(tmp_path)
    started = []
    real_start = cli_main.Deadline.start

    def spy(budget=120.0, cancel_event=None):
        deadline = real_start(budget, cancel_event)
        started.append(deadline)
        return deadline

    monkeypatch.setattr(cli_main.Deadline, "start", staticmethod(spy))
    code = cli_main.main(["analyze", "--repo", str(repo), "--environment", "local"])

    output = "".join(capsys.readouterr())
    # 0 = diagnosed, 2 = abstained: both mean the analysis completed.
    assert code in (0, 2), output
    assert len(started) == 1, "one budget per request"
    assert started[0].budget == 120.0
    # the report goes through the renderer, which now always shows extraction state
    assert "Extraction" in output
    assert SECRET not in output
