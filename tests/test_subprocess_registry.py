"""Wave 5a (TD-011): subprocess registry + honest shutdown report.

The registry holds Popen objects, never bare PIDs. terminate_all
reuses the proven verified process-group termination. The shutdown
report states only what was verified: terminated n=<count> when every
group is proven gone, termination_failed with the failure count
otherwise, and exit codes are unchanged (drain-expired/expedited = 1).
llm_socket=not_claimed stays (TD-009 untouched).
"""
from __future__ import annotations

import io
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import web_app
from collectors import git_collector
from collectors.git_collector import (
    _register_process,
    _unregister_process,
    live_subprocess_count,
    terminate_all_subprocesses,
)

CHILD_SCRIPT = """\
import os
import signal
import sys
import time

pid_file = sys.argv[1]
signal.signal(signal.SIGTERM, signal.SIG_IGN)
pid = os.fork()
if pid == 0:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    with open(pid_file + ".grandchild", "w", encoding="utf-8") as handle:
        handle.write(str(os.getpid()))
    time.sleep(120)
    os._exit(0)
with open(pid_file, "w", encoding="utf-8") as handle:
    handle.write(str(os.getpid()))
time.sleep(120)
os._exit(0)
"""


def _alive(pid: int) -> bool:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    fields = raw[raw.rindex(")") + 2:].split()
    return bool(fields) and fields[0] != "Z"


def _wait_for(path: Path, timeout: float = 10.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            text = path.read_text(encoding="utf-8").strip()
            if text:
                return int(text)
        time.sleep(0.05)
    pytest.fail(f"{path} was never written")


@pytest.fixture(autouse=True)
def _clean_registry():
    assert live_subprocess_count() == 0
    yield
    terminate_all_subprocesses()
    assert live_subprocess_count() == 0


def _spawn_hanging(tmp_path, name="pid.txt"):
    script = tmp_path / "hanging_child.py"
    if not script.exists():
        script.write_text(CHILD_SCRIPT, encoding="utf-8")
    pid_file = tmp_path / name
    process = subprocess.Popen(
        [sys.executable, str(script), str(pid_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    child_pid = _wait_for(pid_file)
    grandchild_pid = _wait_for(Path(str(pid_file) + ".grandchild"))
    return process, child_pid, grandchild_pid


def test_register_unregister_and_count(tmp_path):
    process, _child, _grandchild = _spawn_hanging(tmp_path)
    try:
        _register_process(process)
        _register_process(process)
        assert live_subprocess_count() == 1
        _unregister_process(process)
        assert live_subprocess_count() == 0
        _unregister_process(process)
        assert live_subprocess_count() == 0
    finally:
        _register_process(process)
        terminate_all_subprocesses()


def test_terminate_all_kills_registered_group_with_proof(tmp_path):
    process, child_pid, grandchild_pid = _spawn_hanging(tmp_path)
    _register_process(process)
    assert _alive(child_pid) and _alive(grandchild_pid)

    terminated, failures = terminate_all_subprocesses()

    assert (terminated, failures) == (1, 0)
    assert not _alive(child_pid)
    assert not _alive(grandchild_pid)
    assert live_subprocess_count() == 0


def test_terminate_all_empty_registry_is_honest_zero():
    assert terminate_all_subprocesses() == (0, 0)


def test_terminate_all_already_dead_counts_only_when_verified(tmp_path):
    process = subprocess.Popen(
        [sys.executable, "-c", "pass"], start_new_session=True
    )
    process.wait(timeout=10)
    _register_process(process)
    terminated, failures = terminate_all_subprocesses()
    assert (terminated, failures) == (1, 0)
    assert live_subprocess_count() == 0


def test_concurrent_register_unregister_during_terminate_all(tmp_path):
    process, child_pid, grandchild_pid = _spawn_hanging(tmp_path)
    _register_process(process)
    errors = []

    def churn():
        try:
            for _ in range(200):
                dummy = subprocess.Popen(
                    [sys.executable, "-c", "pass"], start_new_session=True
                )
                _register_process(dummy)
                dummy.wait(timeout=10)
                _unregister_process(dummy)
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=churn)
    thread.start()
    terminated, failures = terminate_all_subprocesses()
    thread.join(timeout=30)

    assert errors == []
    assert failures == 0
    assert terminated >= 1
    assert not _alive(child_pid)
    assert not _alive(grandchild_pid)


def test_git_run_registers_and_unregisters(tmp_path, monkeypatch):
    seen = []
    real_register = git_collector._register_process

    def spy(process):
        seen.append(process)
        real_register(process)

    monkeypatch.setattr(git_collector, "_register_process", spy)
    collector = git_collector.GitCollector.__new__(git_collector.GitCollector)
    collector._cwd = str(tmp_path)
    out = collector._run_git_once(
        [sys.executable, "-c", "print('ok')"],
        env=dict(os.environ),
        pass_fds=(),
        timeout=10,
    )
    assert out.strip() == "ok"
    assert len(seen) == 1
    assert live_subprocess_count() == 0

    with pytest.raises(git_collector.GitCollectorError):
        collector._run_git_once(
            [sys.executable, "-c", "raise SystemExit(3)"],
            env=dict(os.environ),
            pass_fds=(),
            timeout=10,
        )
    assert live_subprocess_count() == 0


class _FakeServer:
    def __init__(self):
        self.shutdown_called = False
        self.closed = False

    def shutdown(self):
        self.shutdown_called = True

    def server_close(self):
        self.closed = True


class _FakeHandler:
    shutting_down = threading.Event()
    cancel_requested = threading.Event()
    drained = threading.Event()
    active_requests = 0


def _lifecycle(stream, grace=0.05):
    _FakeHandler.shutting_down.clear()
    _FakeHandler.cancel_requested.clear()
    _FakeHandler.drained.clear()
    _FakeHandler.active_requests = 0
    return web_app.ShutdownLifecycle(
        _FakeServer(), handler=_FakeHandler, grace_seconds=grace, stream=stream
    )


def _reports(stream):
    parsed = {}
    for line in stream.getvalue().splitlines():
        if line.startswith("[shutdown]"):
            fields = dict(
                part.split("=", 1) for part in line.split()[1:] if "=" in part
            )
            parsed[fields["phase"]] = fields
    return parsed


def test_clean_drain_reports_none_and_kills_nothing(tmp_path):
    process, child_pid, _grandchild = _spawn_hanging(tmp_path)
    _register_process(process)
    try:
        stream = io.StringIO()
        lifecycle = _lifecycle(stream)
        _FakeHandler.drained.set()
        lifecycle._signum = 15
        lifecycle._drain()
        drain = _reports(stream)["drain"]
        assert drain["drained"] == "true"
        assert drain["exit_code"] == "0"
        assert drain["subprocesses"] == "still_running"
        assert drain["n"] == "1"
        assert drain["llm_socket"] == "not_claimed"
        assert _alive(child_pid)
    finally:
        terminate_all_subprocesses()


def test_expired_drain_terminates_and_reports_verified(tmp_path):
    process, child_pid, grandchild_pid = _spawn_hanging(tmp_path)
    _register_process(process)
    stream = io.StringIO()
    lifecycle = _lifecycle(stream, grace=0.05)
    lifecycle._signum = 15
    _FakeHandler.active_requests = 1
    lifecycle._drain()

    drain = _reports(stream)["drain"]
    assert drain["drained"] == "false"
    assert drain["exit_code"] == "1"
    assert drain["subprocesses"] == "terminated"
    assert drain["n"] == "1"
    assert drain["llm_socket"] == "not_claimed"
    assert not _alive(child_pid)
    assert not _alive(grandchild_pid)
    assert lifecycle.drain_expired is True


def test_expedited_pending_then_closed_verified(tmp_path):
    process, child_pid, grandchild_pid = _spawn_hanging(tmp_path)
    _register_process(process)
    stream = io.StringIO()
    lifecycle = _lifecycle(stream)
    lifecycle._signum = 15
    lifecycle.expedite(15)
    lifecycle.wait_closed(timeout=30)

    reports = _reports(stream)
    assert reports["expedited"]["subprocesses"] == "pending"
    assert reports["expedited"]["exit_code"] == "1"
    assert reports["closed"]["subprocesses"] == "terminated"
    assert reports["closed"]["n"] == "1"
    assert reports["closed"]["exit_code"] == "1"
    assert reports["closed"]["llm_socket"] == "not_claimed"
    assert not _alive(child_pid)
    assert not _alive(grandchild_pid)
    assert lifecycle.expedited is True


def test_termination_failure_is_stated_not_claimed(monkeypatch):
    monkeypatch.setattr(
        web_app, "terminate_all_subprocesses", lambda: (2, 1)
    )
    fields = web_app.ShutdownLifecycle._terminate_subprocesses()
    assert fields == {
        "subprocesses": "termination_failed",
        "n": 2,
        "failures": 1,
    }
