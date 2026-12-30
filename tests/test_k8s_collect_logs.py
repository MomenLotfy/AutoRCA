"""Log fallback in the collector when kubectl brings back no real log.

kubectl logs --previous can exit 0 with stdout exactly "unable to retrieve
container logs for containerd://<id>" when the previous container instance's
log file is gone. That sentinel is not evidence: collect() must fall back
to the current container's log, and if that is unusable too, write no
previous.log and pass no log flag. A real log that merely contains the
phrase mid-text must be kept verbatim.
"""
import json
from types import SimpleNamespace

import pytest

from collectors import k8s_collect

POD = {
    "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "app"},
    "spec": {"containers": [{"name": "app", "image": "example/app"}]},
    "status": {"containerStatuses": [
        {"name": "app", "restartCount": 3,
         "state": {"waiting": {"reason": "CrashLoopBackOff"}},
         "lastState": {"terminated": {"exitCode": 1, "reason": "Error"}}}]},
}
SENTINEL = ("unable to retrieve container logs for "
            "containerd://e3f5be20eb3e22aa4179e1cc8e9d28bd263ca865201b1a25bd4ba114869a7121\n")
REAL_LOG = "starting app\nfatal: cannot connect to database\n"


def result(returncode, stdout):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")


def fake_kubectl(monkeypatch, previous, current):
    """Replay canned kubectl answers; record every call's arguments."""
    calls = []

    def _kubectl(context, *args):
        calls.append(args)
        if args[:2] == ("get", "pod"):
            return result(0, json.dumps(POD))
        if args[:2] == ("get", "events"):
            return result(1, "")
        if args[0] == "logs" and "--previous" in args:
            return previous
        if args[0] == "logs":
            return current
        raise AssertionError(f"unexpected kubectl call: {args}")

    monkeypatch.setattr(k8s_collect, "_kubectl", _kubectl)
    return calls


def log_calls(calls):
    return [args for args in calls if args[0] == "logs"]


def test_previous_sentinel_falls_back_to_current_log(tmp_path, monkeypatch):
    calls = fake_kubectl(monkeypatch, result(0, SENTINEL), result(0, REAL_LOG))
    flags = k8s_collect.collect("app", "default", None, tmp_path)
    assert (tmp_path / "previous.log").read_text() == REAL_LOG
    assert f"--docker-log={tmp_path / 'previous.log'}" in flags
    assert len(log_calls(calls)) == 2  # --previous, then current


@pytest.mark.parametrize("runtime", ["docker", "containerd", "cri-o"])
def test_sentinel_runtime_variants_fall_back(tmp_path, monkeypatch, runtime):
    sentinel = f"unable to retrieve container logs for {runtime}://abc123\n"
    fake_kubectl(monkeypatch, result(0, sentinel), result(0, REAL_LOG))
    k8s_collect.collect("app", "default", None, tmp_path)
    assert (tmp_path / "previous.log").read_text() == REAL_LOG


def test_both_sentinel_writes_no_log_and_no_flag(tmp_path, monkeypatch):
    fake_kubectl(monkeypatch, result(0, SENTINEL), result(0, SENTINEL))
    flags = k8s_collect.collect("app", "default", None, tmp_path)
    assert not (tmp_path / "previous.log").exists()
    assert flags == [f"--k8s-pod={tmp_path / 'pod.json'}"]


def test_real_log_containing_the_phrase_is_kept(tmp_path, monkeypatch):
    log = ("starting app\n"
           "warn: unable to retrieve container logs for containerd://abc123 "
           "from the sidecar, continuing\n"
           "fatal: cannot connect to database\n")
    calls = fake_kubectl(monkeypatch, result(0, log), result(0, REAL_LOG))
    k8s_collect.collect("app", "default", None, tmp_path)
    assert (tmp_path / "previous.log").read_text() == log
    assert len(log_calls(calls)) == 1  # no fallback: the log is real


def test_previous_failure_still_falls_back_to_current(tmp_path, monkeypatch):
    fake_kubectl(monkeypatch, result(1, ""), result(0, REAL_LOG))
    flags = k8s_collect.collect("app", "default", None, tmp_path)
    assert (tmp_path / "previous.log").read_text() == REAL_LOG
    assert f"--docker-log={tmp_path / 'previous.log'}" in flags


def test_normal_previous_log_kept_without_current_call(tmp_path, monkeypatch):
    calls = fake_kubectl(monkeypatch, result(0, REAL_LOG), result(0, "other\n"))
    k8s_collect.collect("app", "default", None, tmp_path)
    assert (tmp_path / "previous.log").read_text() == REAL_LOG
    assert len(log_calls(calls)) == 1


def test_empty_previous_falls_back_and_empty_current_writes_nothing(
        tmp_path, monkeypatch):
    calls = fake_kubectl(monkeypatch, result(0, "  \n"), result(0, ""))
    flags = k8s_collect.collect("app", "default", None, tmp_path)
    assert len(log_calls(calls)) == 2
    assert not (tmp_path / "previous.log").exists()
    assert flags == [f"--k8s-pod={tmp_path / 'pod.json'}"]
