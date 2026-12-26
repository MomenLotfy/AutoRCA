"""
tests/test_git_collector_termination.py
-----------------------------------------------------------------------------
subprocess.run(timeout=...) kills only the direct child, so a git process that
spawns children (hooks, external diff drivers, pager) leaves them running after
the timeout. Sprint 8 runs git in its own process group and terminates the
group: SIGTERM, SIGKILL after the grace period, then a real check that nothing
survived.

These tests use real processes. The child ignores SIGTERM and forks a
grandchild that also ignores SIGTERM, so only the SIGKILL escalation can end
them - which is exactly the case the old code could not handle.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from access import AccessPolicy
from collectors import git_collector
from collectors.git_collector import GitCollector, GitCollectorError, _terminate_process_group

CHILD_SCRIPT = """\
import os
import signal
import sys
import time

pid_file = sys.argv[1]

signal.signal(signal.SIGTERM, signal.SIG_IGN)

pid = os.fork()
if pid == 0:
    # grandchild: also ignores SIGTERM, so only SIGKILL ends it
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
    """Alive means running: a zombie has released everything it held."""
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


@pytest.fixture()
def hanging_tree(tmp_path):
    script = tmp_path / "hanging_child.py"
    script.write_text(CHILD_SCRIPT, encoding="utf-8")
    pid_file = tmp_path / "pid.txt"
    process = subprocess.Popen(
        [sys.executable, str(script), str(pid_file)],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    parent_pid = _wait_for(pid_file)
    grandchild_pid = _wait_for(tmp_path / "pid.txt.grandchild")
    yield process, parent_pid, grandchild_pid
    for pid in (grandchild_pid, parent_pid):
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass


@pytest.fixture()
def repo(tmp_path) -> Path:
    repo_path = tmp_path / "repo"
    repo_path.mkdir()
    subprocess.run(["git", "-C", str(repo_path), "init", "-q"], check=True)
    return repo_path


def _collector(path: Path) -> GitCollector:
    policy = AccessPolicy.from_roots([str(path.parent)], max_bytes=8 * 1024 * 1024)
    return GitCollector(policy.open_dir(str(path)))


def test_process_group_termination_kills_children_that_ignore_sigterm(hanging_tree):
    process, parent_pid, grandchild_pid = hanging_tree
    assert _alive(grandchild_pid), "the grandchild must be running before the test"

    terminated = _terminate_process_group(process, grace_seconds=0.5)

    assert terminated is True
    process.wait(timeout=10)
    assert not _alive(parent_pid)
    assert not _alive(grandchild_pid), "a surviving grandchild would keep holding the repo"


def test_run_git_once_reports_a_timeout_and_leaves_nothing_behind(tmp_path, repo, hanging_tree):
    process, parent_pid, grandchild_pid = hanging_tree
    collector = _collector(repo)
    script = tmp_path / "hanging_child.py"

    with pytest.raises(GitCollectorError) as exc_info:
        collector._run_git_once(
            [sys.executable, str(script), str(tmp_path / "second.txt")],
            env=dict(os.environ),
            pass_fds=(),
            timeout=0.5,
        )

    assert "time limit" in str(exc_info.value)
    # the process group of this call, including its grandchild, is gone
    for pid_file in (tmp_path / "second.txt", tmp_path / "second.txt.grandchild"):
        assert pid_file.exists(), "the child never started, so nothing was proven"
        assert not _alive(int(pid_file.read_text(encoding="utf-8").strip()))


def test_termination_of_an_already_dead_process_is_not_a_failure():
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait(timeout=10)
    assert _terminate_process_group(process, grace_seconds=0.1) is True


def test_oserror_is_retried_exactly_twice(repo, monkeypatch):
    collector = _collector(repo)
    attempts = []

    def _spy(self, command, **kwargs):
        attempts.append(command)
        raise OSError("cannot execute git")

    monkeypatch.setattr(git_collector.GitCollector, "_run_git_once", _spy)
    with pytest.raises(GitCollectorError):
        collector._git("status", timeout_seconds=5)

    assert len(attempts) == git_collector.GIT_RETRY_ATTEMPTS == 2


def test_a_failing_git_command_is_not_retried(repo, monkeypatch):
    """A real git failure is a result, not a transient error."""
    collector = _collector(repo)
    attempts = []
    real_run = git_collector.GitCollector._run_git_once

    def _spy(self, command, **kwargs):
        attempts.append(command)
        return real_run(self, command, **kwargs)

    monkeypatch.setattr(git_collector.GitCollector, "_run_git_once", _spy)
    with pytest.raises(GitCollectorError):
        collector._git("rev-parse", "--verify", "does-not-exist-ref", timeout_seconds=5)

    assert len(attempts) == 1


def test_deadline_shrinks_the_git_timeout(repo, monkeypatch):
    from engine.deadline import Deadline

    collector = _collector(repo)
    seen = []

    def _spy(self, command, *, env, pass_fds, timeout):
        seen.append(timeout)
        return "0" * 40

    monkeypatch.setattr(git_collector.GitCollector, "_run_git_once", _spy)
    collector.resolve_commit_sha(deadline=Deadline.start(5))
    assert seen and seen[0] <= 5.0


def test_exhausted_deadline_refuses_to_run_git(repo):
    from engine.deadline import Deadline

    collector = _collector(repo)
    deadline = Deadline.start(0.01)
    time.sleep(0.02)
    with pytest.raises(Exception) as exc_info:
        collector.resolve_commit_sha(deadline=deadline)
    assert type(exc_info.value).__name__ in {"DeadlineExceeded", "GitCollectorError"}
