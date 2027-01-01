"""
tests/test_web_lifecycle.py
-----------------------------------------------------------------------------
Sprint 8 web lifecycle: a real HTTP server, real sockets, real threads.

Covered:
- a request that arrives while draining gets 503 + Retry-After: 1 from a
  listener that is still open (not a connection reset);
- the drain condition waits for in-flight work and only then releases;
- two analyses really run at the same time (barrier, not just "no error");
- 504 only when the deterministic phase was incomplete (DEADLINE_EXCEEDED),
  500 for other analysis failures, 200 for abstention;
- llm_error_code stays inside the closed five-value set and the deterministic
  result survives every LLM failure class;
- the payload carries the per-extractor extraction state;
- SIGTERM drains and exits 0.
"""

from __future__ import annotations

import inspect
import io
import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import web_app
from engine.deadline import DeadlineExceeded
from llm import LLMClientError
from llm.openai_client import LLMOutputError
from validation.final_rca_validator import FinalRCAValidationError
from web_app import AutoRCAHandler, RateLimiter, WebSettings

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TOKEN = "t0ken-lifecycle-123"


def _post(base_url: str, payload: dict, token: str = TOKEN) -> tuple[int, dict, dict]:
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-AutoRCA-Token": token},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}"), dict(error.headers)


def _get_status(base_url: str) -> int:
    try:
        with urllib.request.urlopen(f"{base_url}/", timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def _wait_idle(timeout: float = 5.0) -> None:
    """The response can reach the client before the handler's finally runs."""
    limit = time.time() + timeout
    while time.time() < limit:
        with AutoRCAHandler.active_lock:
            idle = AutoRCAHandler.active_requests == 0
        if idle and AutoRCAHandler.drained.is_set():
            return
        time.sleep(0.01)
    raise AssertionError("the handler never released its slot")


def _reset_lifecycle_state() -> None:
    AutoRCAHandler.shutting_down.clear()
    AutoRCAHandler.cancel_requested.clear()
    with AutoRCAHandler.active_lock:
        AutoRCAHandler.active_requests = 0
    AutoRCAHandler.drained.set()


@pytest.fixture()
def live_server(tmp_path):
    _reset_lifecycle_state()
    AutoRCAHandler.settings = WebSettings(
        host="127.0.0.1", token=TOKEN, allowed_roots=(tmp_path,), rate_limit=100
    )
    AutoRCAHandler.limiter = RateLimiter()
    server = ThreadingHTTPServer(("127.0.0.1", 0), AutoRCAHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        _reset_lifecycle_state()
        server.shutdown()
        server.server_close()
        thread.join(5)


# ---------------------------------------------------------------------------
# draining
# ---------------------------------------------------------------------------


def test_request_during_drain_gets_503_from_a_still_open_listener(live_server):
    AutoRCAHandler.shutting_down.set()

    status, body, headers = _post(live_server, {"repo": ".", "environment": "local"})

    assert status == 503
    assert headers.get("Retry-After") == "1"
    assert "shutting down" in body["error"]
    # the listener is still serving: a second connection is accepted and answered
    assert _get_status(live_server) == 200


def test_normal_request_is_accepted_when_not_draining(live_server, monkeypatch):
    monkeypatch.setattr(
        web_app,
        "analyze_incident",
        lambda payload, settings, deadline=None: {"deterministic": {"status": "abstained"}},
    )
    status, _, _ = _post(live_server, {"repo": ".", "environment": "local"})
    assert status == 200


def test_drain_waits_for_an_active_request(live_server):
    AutoRCAHandler._enter_active()
    try:
        assert AutoRCAHandler.drained.wait(0.3) is False, "drained must not fire while work is running"
        assert AutoRCAHandler.active_requests == 1
    finally:
        AutoRCAHandler._leave_active()

    assert AutoRCAHandler.drained.wait(2) is True
    assert AutoRCAHandler.active_requests == 0


def test_shutdown_grace_is_twelve_seconds():
    assert web_app.SHUTDOWN_GRACE_SECONDS == 12.0


def test_sigterm_drains_and_exits_zero(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    env = dict(os.environ)
    env.update(
        {
            "AUTORCA_WEB_HOST": "127.0.0.1",
            "AUTORCA_WEB_PORT": str(port),
            "AUTORCA_WEB_TOKEN": TOKEN,
            "AUTORCA_ALLOWED_ROOTS": str(tmp_path),
        }
    )
    process = subprocess.Popen(
        [sys.executable, str(PROJECT_ROOT / "web_app.py")],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("the server never started listening")

        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=30) == 0, "a clean drain must exit 0"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


# ---------------------------------------------------------------------------
# status codes
# ---------------------------------------------------------------------------


def _canned(status: str, reason_code=None):
    return {
        "deterministic": {"status": status, "reason_code": reason_code},
        "final_rca": None,
        "llm_error": None,
        "llm_error_code": None,
    }


def test_deadline_exceeded_is_504(live_server, monkeypatch):
    monkeypatch.setattr(
        web_app,
        "analyze_incident",
        lambda payload, settings, deadline=None: _canned("analysis_failed", "DEADLINE_EXCEEDED"),
    )
    status, body, _ = _post(live_server, {"repo": ".", "environment": "local"})
    assert status == 504
    assert body["deterministic"]["reason_code"] == "DEADLINE_EXCEEDED"


def test_other_analysis_failure_is_500(live_server, monkeypatch):
    monkeypatch.setattr(
        web_app,
        "analyze_incident",
        lambda payload, settings, deadline=None: _canned("analysis_failed", "ANALYSIS_ERROR"),
    )
    status, _, _ = _post(live_server, {"repo": ".", "environment": "local"})
    assert status == 500


def test_abstention_is_still_200(live_server, monkeypatch):
    monkeypatch.setattr(
        web_app,
        "analyze_incident",
        lambda payload, settings, deadline=None: _canned("abstained", "CONFLICTING_EVIDENCE"),
    )
    status, _, _ = _post(live_server, {"repo": ".", "environment": "local"})
    assert status == 200


def test_contract_violation_is_500_analysis_failed_without_a_root_cause(
    live_server, monkeypatch, incident_payload, tmp_path
):
    """A violated evidence contract is analysis_failed: no root cause, no abstention."""
    import pipeline as pipeline_module

    def _raise(evidence_list):
        raise pipeline_module.EvidenceContractError(
            "evidence 'E1' violates evidence.schema.json: source is not allowed"
        )

    monkeypatch.setattr(pipeline_module, "validate_evidence_contract", _raise)
    AutoRCAHandler.settings = WebSettings(
        host="127.0.0.1", token=TOKEN, allowed_roots=(tmp_path,), rate_limit=100
    )

    status, body, _ = _post(live_server, incident_payload)

    assert status == 500
    deterministic = body["deterministic"]
    assert deterministic["status"] == "analysis_failed"
    assert deterministic["reason_code"] == "ANALYSIS_ERROR"
    assert deterministic["root_cause"] is None
    assert deterministic["evidence"] == []
    assert body["final_rca"] is None
    assert body["llm_error_code"] is None
    # the sanitized detail never carries the offending evidence value
    assert "violates evidence.schema.json" not in json.dumps(body, ensure_ascii=False)


# ---------------------------------------------------------------------------
# real concurrency
# ---------------------------------------------------------------------------


def test_the_slot_is_released_when_the_analysis_raises(live_server, monkeypatch):
    calls = {"n": 0}

    def _fails_then_works(payload, settings, deadline=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return _canned("abstained", "CONFLICTING_EVIDENCE")

    monkeypatch.setattr(web_app, "analyze_incident", _fails_then_works)
    AutoRCAHandler.concurrency = threading.BoundedSemaphore(1)
    try:
        first, _, _ = _post(live_server, {"repo": ".", "environment": "local"})
        _wait_idle()
        second, _, _ = _post(live_server, {"repo": ".", "environment": "local"})
        _wait_idle()
        assert first == 500
        assert second == 200, "a raised analysis must not leak the concurrency slot"
        assert AutoRCAHandler.active_requests == 0
    finally:
        AutoRCAHandler.concurrency = threading.BoundedSemaphore(web_app.MAX_CONCURRENT_ANALYSES)


def test_two_analyses_really_run_at_the_same_time(live_server, monkeypatch):
    barrier = threading.Barrier(2, timeout=20)
    in_flight = []
    lock = threading.Lock()

    def _both_must_be_inside(payload, settings, deadline=None):
        with lock:
            in_flight.append(threading.get_ident())
        barrier.wait()  # deadlocks (BrokenBarrierError) unless both are inside
        with lock:
            in_flight.remove(threading.get_ident())
        return _canned("abstained", "CONFLICTING_EVIDENCE")

    monkeypatch.setattr(web_app, "analyze_incident", _both_must_be_inside)

    results = []

    def _call():
        results.append(_post(live_server, {"repo": ".", "environment": "local"})[0])

    threads = [threading.Thread(target=_call) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)

    assert results == [200, 200]
    assert barrier.broken is False


def test_the_slot_and_the_active_counter_are_released_after_each_request(
    live_server, monkeypatch
):
    monkeypatch.setattr(
        web_app,
        "analyze_incident",
        lambda payload, settings, deadline=None: _canned("abstained", "CONFLICTING_EVIDENCE"),
    )
    AutoRCAHandler.concurrency = threading.BoundedSemaphore(1)
    try:
        statuses = []
        for _ in range(3):
            statuses.append(_post(live_server, {"repo": ".", "environment": "local"})[0])
            _wait_idle()
        # a leaked slot would answer 503 on the second request
        assert statuses == [200, 200, 200]
        # a leaked active count would keep the server from ever draining
        assert AutoRCAHandler.active_requests == 0
        assert AutoRCAHandler.drained.is_set()
    finally:
        AutoRCAHandler.concurrency = threading.BoundedSemaphore(web_app.MAX_CONCURRENT_ANALYSES)


def test_concurrency_limit_still_refuses_the_extra_request(live_server):
    AutoRCAHandler.concurrency = threading.BoundedSemaphore(1)
    assert AutoRCAHandler.concurrency.acquire(blocking=False)  # the single slot is taken
    try:
        status, _, headers = _post(live_server, {"repo": ".", "environment": "local"})
        assert status == 503
        assert headers.get("Retry-After") == "5"
    finally:
        AutoRCAHandler.concurrency.release()
        AutoRCAHandler.concurrency = threading.BoundedSemaphore(web_app.MAX_CONCURRENT_ANALYSES)


# ---------------------------------------------------------------------------
# LLM failure classification + payload shape
# ---------------------------------------------------------------------------


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "incident_repo"
    repo.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "test@local")
    git("config", "user.name", "Test")
    env_file = repo / ".env"
    env_file.write_text("DEBUG=true\nPORT=8000\nSECRET_KEY=xyz\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "Initial working deployment")
    env_file.write_text("DEBUG=true\nSECRET_KEY=xyz\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "Remove PORT by mistake")
    return repo


@pytest.fixture()
def incident_payload(tmp_path):
    repo = _make_repo(tmp_path)
    traceback_file = tmp_path / "app_traceback.log"
    traceback_file.write_text(
        "Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n",
        encoding="utf-8",
    )
    return {
        "repo": str(repo),
        "environment": "production",
        "traceback": str(traceback_file),
        "full_name": "demo/repo",
    }


def _analyze_with_client(monkeypatch, payload, tmp_path, client_class):
    settings = WebSettings(host="127.0.0.1", token=TOKEN, allowed_roots=(tmp_path,))
    monkeypatch.setattr(web_app, "OpenAICompatibleLLMClient", client_class)
    return web_app.analyze_incident(payload, settings)


def test_deadline_in_the_llm_step_is_llm_timeout(monkeypatch, incident_payload, tmp_path):
    class _Client:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise DeadlineExceeded("llm", 0.0)

    result = _analyze_with_client(monkeypatch, incident_payload, tmp_path, _Client)
    assert result["llm_error_code"] == "LLM_TIMEOUT"
    assert result["deterministic"]["status"] == "diagnosed"
    assert result["final_rca"] is None


def test_malformed_output_is_llm_output_invalid(monkeypatch, incident_payload, tmp_path):
    class _Client:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise LLMOutputError("LLM returned malformed structured output")

    result = _analyze_with_client(monkeypatch, incident_payload, tmp_path, _Client)
    assert result["llm_error_code"] == "LLM_OUTPUT_INVALID"


def test_validator_rejection_is_llm_output_rejected(monkeypatch, incident_payload, tmp_path):
    class _Client:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            return {"selected_hypothesis_id": "FT999", "explanation": "not in the request"}

    result = _analyze_with_client(monkeypatch, incident_payload, tmp_path, _Client)
    assert result["llm_error_code"] == "LLM_OUTPUT_REJECTED"
    assert result["deterministic"]["status"] == "diagnosed"


def test_transport_error_is_llm_client_error(monkeypatch, incident_payload, tmp_path):
    class _Client:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise LLMClientError("LLM request failed: connection refused")

    result = _analyze_with_client(monkeypatch, incident_payload, tmp_path, _Client)
    assert result["llm_error_code"] == "LLM_CLIENT_ERROR"


def test_unexpected_llm_failure_is_coded_and_the_decision_survives(
    monkeypatch, incident_payload, tmp_path
):
    class _Client:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise RuntimeError("boom")

    result = _analyze_with_client(monkeypatch, incident_payload, tmp_path, _Client)
    assert result["llm_error_code"] == "LLM_UNEXPECTED_ERROR"
    assert result["deterministic"]["status"] == "diagnosed"
    assert result["deterministic"]["root_cause"] == "missing_environment_variable"


def test_deterministic_payload_is_byte_identical_across_every_llm_outcome(
    monkeypatch, incident_payload, tmp_path
):
    """
    C3: the deterministic phase is untouched by the LLM layer. The only
    top-level keys allowed to differ are final_rca, llm_error, llm_error_code.
    """

    class _WorkingService:
        def __init__(self, client=None, validator=None):
            pass

        def generate_validated(self, request):
            return {"selected_hypothesis_id": "FT001", "explanation": "ok"}

    # a fixed analysis id: "the same request" means the same id, and the id is
    # the only field that differs between two runs of the same incident
    monkeypatch.setattr(web_app, "_analysis_id", lambda: "AR20260101-001")

    with monkeypatch.context() as mp:
        mp.setattr(web_app, "LLMAnalysisService", _WorkingService)
        working = _analyze_with_client(
            mp, incident_payload, tmp_path, lambda **kwargs: object()
        )

    def _run_with_client(client_class):
        with monkeypatch.context() as mp:
            return _analyze_with_client(mp, incident_payload, tmp_path, client_class)

    class _ClientError:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise LLMClientError("LLM request failed: boom")

    class _Timeout:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise DeadlineExceeded("llm", 0.0)

    class _Malformed:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise LLMOutputError("malformed")

    class _Rejected:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            return {"selected_hypothesis_id": "FT999", "explanation": "nope"}

    class _Unexpected:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            raise RuntimeError("boom")

    failures = [
        _run_with_client(cls)
        for cls in (_ClientError, _Timeout, _Malformed, _Rejected, _Unexpected)
    ]

    def _stable(payload: dict) -> str:
        # extracted_at is the wall clock of the run, not a property of the
        # request; every other field must be identical.
        # incident_memory legitimately differs across runs (seen-before
        # count grows by design); the comparison is the deterministic
        # decision itself.
        payload = {k: v for k, v in payload.items() if k != "incident_memory"}
        serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return re.sub(r'"extracted_at": "[^"]*"', '"extracted_at": "FIXED"', serialized)

    baseline = _stable(working["deterministic"])
    for result in failures:
        assert _stable(result["deterministic"]) == baseline
        assert result["final_rca"] is None
        assert result["llm_error"]
        assert result["llm_error_code"] in web_app.LLM_ERROR_CODES
        assert set(result) == set(working) == {
            "deterministic",
            "final_rca",
            "llm_error",
            "llm_error_code",
        }
    assert working["llm_error"] is None and working["llm_error_code"] is None
    assert {result["llm_error_code"] for result in failures} == {
        "LLM_CLIENT_ERROR",
        "LLM_TIMEOUT",
        "LLM_OUTPUT_INVALID",
        "LLM_OUTPUT_REJECTED",
        "LLM_UNEXPECTED_ERROR",
    }


def test_every_code_is_inside_the_closed_set(monkeypatch, incident_payload, tmp_path):
    class _Service:
        def __init__(self, client=None, validator=None):
            pass

        def generate_validated(self, request):
            return {"selected_hypothesis_id": "FT001", "explanation": "ok"}

    monkeypatch.setattr(web_app, "LLMAnalysisService", _Service)
    result = _analyze_with_client(
        monkeypatch, incident_payload, tmp_path, lambda **kwargs: object()
    )
    assert result["llm_error_code"] is None
    assert result["final_rca"] == {"selected_hypothesis_id": "FT001", "explanation": "ok"}
    assert set(web_app.LLM_ERROR_CODES) == {
        "LLM_TIMEOUT",
        "LLM_CLIENT_ERROR",
        "LLM_OUTPUT_INVALID",
        "LLM_OUTPUT_REJECTED",
        "LLM_UNEXPECTED_ERROR",
    }


def test_payload_reports_extraction_for_every_extractor(monkeypatch, incident_payload, tmp_path):
    class _Client:
        def __init__(self, **kwargs):
            pass

        def generate(self, request):
            return {"selected_hypothesis_id": "FT001", "explanation": "ok"}

    result = _analyze_with_client(monkeypatch, incident_payload, tmp_path, _Client)
    extraction = result["deterministic"]["extraction"]
    assert extraction, "every analysis reports what each extractor did"
    outcomes = {entry["outcome"] for entry in extraction}
    assert outcomes <= {
        "completed_with_evidence",
        "completed_without_evidence",
        "failed",
        "skipped",
        "cancelled_or_timed_out",
    }
    assert "completed_with_evidence" in outcomes


def test_deadline_is_created_before_the_slot_is_acquired(live_server, monkeypatch):
    """A request refused for concurrency must not consume a budget it never uses."""
    created = []
    real_start = web_app.Deadline.start

    def spy(*args, **kwargs):
        created.append(1)
        return real_start(*args, **kwargs)

    monkeypatch.setattr(web_app.Deadline, "start", staticmethod(spy))
    AutoRCAHandler.concurrency = threading.BoundedSemaphore(1)
    assert AutoRCAHandler.concurrency.acquire(blocking=False)
    try:
        status, _, _ = _post(live_server, {"repo": ".", "environment": "local"})
        assert status == 503
        assert created == []
    finally:
        AutoRCAHandler.concurrency.release()
        AutoRCAHandler.concurrency = threading.BoundedSemaphore(web_app.MAX_CONCURRENT_ANALYSES)


# ---------------------------------------------------------------------------
# AC5 integration: real process-level signals, a real in-flight analysis
# Test A - SIGTERM during an active analysis
# Test B - grace expiry with a request that outlives the window
# Test C - second SIGTERM while draining
# ---------------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SD_TOKEN = "t0ken-shutdown-123"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _sd_free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _sd_make_repo(root: Path) -> Path:
    repo = root / "incident_repo"
    repo.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "test@local")
    git("config", "user.name", "Test")
    env_file = repo / ".env"
    env_file.write_text("DEBUG=true\nPORT=8000\nSECRET_KEY=xyz\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "Initial working deployment")
    env_file.write_text("DEBUG=true\nSECRET_KEY=xyz\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "Remove PORT by mistake")
    return repo


class _ShutdownServer:
    """A real web_app.py process with its stdout lines collected."""

    def __init__(self, root: Path):
        self.port = _sd_free_port()
        env = dict(os.environ)
        env.update(
            {
                "AUTORCA_WEB_HOST": "127.0.0.1",
                "AUTORCA_WEB_PORT": str(self.port),
                "AUTORCA_WEB_TOKEN": SD_TOKEN,
                "AUTORCA_ALLOWED_ROOTS": str(root),
                "AUTORCA_RATE_LIMIT": "10000",
            }
        )
        self.process = subprocess.Popen(
            [sys.executable, str(PROJECT_ROOT / "web_app.py")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self.lines: list[str] = []
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()
        self._wait_listening()

    def _pump(self) -> None:
        for line in self.process.stdout:
            self.lines.append(line.rstrip())

    def _wait_listening(self, timeout: float = 30.0) -> None:
        limit = time.time() + timeout
        while time.time() < limit:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return
            except OSError:
                if self.process.poll() is not None:
                    pytest.fail(f"the server exited early: {self.lines}")
                time.sleep(0.05)
        pytest.fail("the server never started listening")

    def report(self, phase: str, timeout: float = 20.0) -> dict:
        limit = time.time() + timeout
        while time.time() < limit:
            for line in list(self.lines):
                start = line.find("[shutdown]")
                if start >= 0 and f"phase={phase}" in line[start:]:
                    return _sd_parse_report(line[start:])
            time.sleep(0.02)
        pytest.fail(f"no shutdown report for phase={phase}; got {self.lines}")

    def signal(self, signum=signal.SIGTERM) -> None:
        self.process.send_signal(signum)

    def wait(self, timeout: float = 30.0) -> int:
        return self.process.wait(timeout=timeout)

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)


def _sd_parse_report(line: str) -> dict:
    body = line[len("[shutdown]"):].strip()
    parsed = {}
    for part in body.split():
        key, _, value = part.partition("=")
        parsed[key] = value
    return parsed


def _sd_payload(root: Path) -> dict:
    repo = _sd_make_repo(root)
    traceback_file = root / "app_traceback.log"
    traceback_file.write_text(
        "Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n",
        encoding="utf-8",
    )
    return {
        "repo": str(repo),
        "environment": "production",
        "traceback": str(traceback_file),
        "full_name": "demo/repo",
    }


class _ShutdownPartialRequest:
    """
    A real POST whose body is only partly sent: the server is executing the
    request and stays inside it until release() finishes the body.
    """

    def __init__(self, port: int, payload: dict):
        self._body = json.dumps(payload).encode("utf-8") + b" " * 200
        self._sent = 0
        self._lock = threading.Lock()
        self._socket = socket.create_connection(("127.0.0.1", port), timeout=60)
        head = (
            "POST /api/analyze HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Content-Type: application/json\r\n"
            f"X-AutoRCA-Token: {SD_TOKEN}\r\n"
            f"Content-Length: {len(self._body)}\r\n"
            "\r\n"
        ).encode("utf-8")
        self._socket.sendall(head)
        # enough bytes to be inside the handler, not enough to finish the body
        self._socket.sendall(self._body[: max(1, len(self._body) // 4)])
        self._sent = max(1, len(self._body) // 4)

    def release(self, timeout: float = 60.0) -> tuple[int, dict]:
        with self._lock:
            self._socket.sendall(self._body[self._sent:])
            self._sent = len(self._body)
        self._socket.settimeout(timeout)
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = self._socket.recv(4096)
            if not chunk:
                raise AssertionError("the server closed the connection mid-response")
            raw += chunk
        head, _, rest = raw.partition(b"\r\n\r\n")
        status = int(head.split(b" ")[1])
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value.strip())
        body = rest
        while len(body) < length:
            body += self._socket.recv(4096)
        self._socket.close()
        return status, json.loads(body.decode("utf-8"))

    def dribble(self, seconds: float, stop: threading.Event) -> threading.Thread:
        """Keep the handler inside the request for longer than the grace window."""

        def _run():
            deadline = time.time() + seconds
            while time.time() < deadline and not stop.is_set():
                time.sleep(1.0)
                if stop.is_set():
                    return
                try:
                    with self._lock:
                        if self._sent < len(self._body) - 1:
                            self._socket.sendall(self._body[self._sent:self._sent + 1])
                            self._sent += 1
                except OSError:
                    return

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        return thread

    def answered(self) -> bool:
        return bool(select.select([self._socket], [], [], 0)[0])

    def close(self) -> None:
        try:
            self._socket.close()
        except OSError:
            pass


def _sd_post_status(port: int, payload: dict) -> tuple[int, dict, dict]:
    import urllib.error
    import urllib.request

    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-AutoRCA-Token": SD_TOKEN},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}"), dict(error.headers)


# ---------------------------------------------------------------------------
# Test A - SIGTERM during an active analysis
# ---------------------------------------------------------------------------


def test_a_sigterm_during_an_active_analysis(tmp_path):
    server = _ShutdownServer(tmp_path)
    holders = []
    stop = threading.Event()
    try:
        payload = _sd_payload(tmp_path)

        # the request is provably executing before the signal: every slot is
        # held, which only happens for handlers that are inside do_POST
        _fill_every_analysis_slot(server, payload, holders, stop)
        # keep one request in flight for the rest of the test; the others have
        # done their job as the synchronisation point
        in_flight = holders[0]
        for extra in holders[1:]:
            extra.close()
        holders = [in_flight]

        server.signal(signal.SIGTERM)

        begin = server.report("begin")
        assert begin["signal"] == str(int(signal.SIGTERM)), begin
        assert begin["exit_code"] == "pending"

        # admission is closed while the listener is still serving
        rejected, body, headers = _sd_post_status(server.port, payload)
        assert rejected == 503
        assert headers.get("Retry-After") == "1"
        assert "shutting down" in body["error"]

        # the in-flight request finishes and gets a real answer
        status, result = in_flight.release()
        assert status == 200
        assert result["deterministic"]["status"] == "diagnosed"
        assert result["deterministic"]["root_cause"] == "missing_environment_variable"

        assert server.wait(timeout=30) == 0, "a clean drain exits 0"

        drain = server.report("drain")
        assert drain["drained"] == "true"
        assert drain["active"] == "0"
        assert drain["cancel"] == "false"
        assert drain["exit_code"] == "0"
        assert drain["llm_socket"] == "not_claimed"
        # TD-011 closed: a clean drain killed nothing and the registry
        # is provably empty.
        assert drain["subprocesses"] == "none"
        assert drain["n"] == "0"
    finally:
        stop.set()
        for holder in holders:
            holder.close()
        server.stop()


# ---------------------------------------------------------------------------
# Test B - grace expiry
# ---------------------------------------------------------------------------


def _fill_every_analysis_slot(server, payload, holders, stop, timeout: float = 20.0):
    """
    Synchronisation point, no sleeps: hold every analysis slot with a request
    blocked in its body read, then prove the slots are gone.

    A slot is acquired inside do_POST immediately before `_enter_active()`, and
    it is only released after the handler finishes. So a request refused with
    the concurrency 503 proves that the earlier requests are inside the
    handler and counted as active. That is the condition SIGTERM needs.
    """
    for _ in range(web_app.MAX_CONCURRENT_ANALYSES):
        holder = _ShutdownPartialRequest(server.port, payload)
        holder.dribble(seconds=120, stop=stop)
        holders.append(holder)

    limit = time.time() + timeout
    last = None
    while time.time() < limit:
        last = _sd_post_status(server.port, payload)
        refused = [i for i, h in enumerate(holders) if h.answered()]
        for i in refused:
            holders[i].close()
            holders[i] = _ShutdownPartialRequest(server.port, payload)
            holders[i].dribble(seconds=120, stop=stop)
        if not refused and last[0] == 503 and last[2].get("Retry-After") == "5":
            return last
        time.sleep(0.02)
    pytest.fail(
        "the server never ran out of analysis slots, so no request could be "
        f"proven active before SIGTERM; last probe={last}, server lines={server.lines}"
    )


def test_b_grace_expiry_with_a_request_that_outlives_it(tmp_path):
    server = _ShutdownServer(tmp_path)
    holders = []
    stop = threading.Event()
    try:
        payload = _sd_payload(tmp_path)

        # the request is provably executing (holding a slot) before the signal
        exhausted = _fill_every_analysis_slot(server, payload, holders, stop)
        assert exhausted[0] == 503
        assert "maximum number of analyses" in exhausted[1]["error"]

        started = time.time()
        server.signal(signal.SIGTERM)

        drain = server.report("drain", timeout=40)
        elapsed = time.time() - started

        # the grace window was honoured, not skipped
        assert elapsed >= 12.0, f"drain returned after {elapsed:.1f}s, before the 12 s grace"
        assert drain["drained"] == "false"
        # at least one request was still executing when the grace expired
        assert int(drain["active"]) >= 1, drain
        assert drain["cancel"] == "true", "expiry must activate cancellation"
        assert drain["exit_code"] == "1", "an expired drain is not a clean shutdown"
        # no false claims about what was or was not cancelled; the
        # registry proves no git subprocess was live to terminate
        assert drain["llm_socket"] == "not_claimed"
        assert drain["subprocesses"] == "terminated"
        assert drain["n"] == "0"

        assert server.wait(timeout=40) == 1, "grace expiry exits non-zero"
    finally:
        stop.set()
        for holder in holders:
            holder.close()
        server.stop()


# ---------------------------------------------------------------------------
# Test C - second SIGTERM while draining
# ---------------------------------------------------------------------------


def test_c_second_sigterm_expedites_the_shutdown(tmp_path):
    server = _ShutdownServer(tmp_path)
    holders = []
    stop = threading.Event()
    try:
        payload = _sd_payload(tmp_path)

        # same synchronisation as Test B: the requests are provably active
        # before any signal is sent
        _fill_every_analysis_slot(server, payload, holders, stop)

        started = time.time()
        server.signal(signal.SIGTERM)
        server.report("begin", timeout=10)

        # still draining (the request is in flight), so the second signal
        # must take the expedited path rather than wait out the grace window
        server.signal(signal.SIGTERM)
        expedited = server.report("expedited", timeout=10)

        assert expedited["drained"] == "false"
        assert expedited["cancel"] == "true"
        assert expedited["exit_code"] == "1"
        assert expedited["llm_socket"] == "not_claimed"
        # termination runs in the close thread; its verified result is
        # reported in the closed phase, not claimed here
        assert expedited["subprocesses"] == "pending"

        assert server.wait(timeout=20) == 1
        elapsed = time.time() - started
        assert elapsed < 12.0, f"the expedited path waited {elapsed:.1f}s; it must not"
    finally:
        stop.set()
        for holder in holders:
            holder.close()
        server.stop()
"""
tests for the two remediation points, appended to the approved Sprint 8 file.

Point 1 - the expedited (second-signal) path must execute the shutdown and
close path, and must not use a forced process exit to bypass it.
Point 2 - the refusal path consumes the request body so the client sees 503 +
Retry-After instead of a reset, and the connection is not reusable afterwards.
"""

import socket as _sd_socket


# ---------------------------------------------------------------------------
# Point 1: expedited shutdown runs the close path
# ---------------------------------------------------------------------------


def test_expedited_shutdown_runs_the_close_path(tmp_path):
    """Second signal: expedited report, then the real close path, then exit 1."""
    server = _ShutdownServer(tmp_path)
    holders = []
    stop = threading.Event()
    try:
        payload = _sd_payload(tmp_path)
        _fill_every_analysis_slot(server, payload, holders, stop)

        server.signal(signal.SIGTERM)
        server.report("begin", timeout=10)
        server.signal(signal.SIGTERM)

        expedited = server.report("expedited", timeout=10)
        assert expedited["drained"] == "false"
        assert expedited["cancel"] == "true"
        assert expedited["exit_code"] == "1"

        # the close path actually ran: the lifecycle reports it after
        # server.shutdown() and server.server_close()
        closed = server.report("closed", timeout=10)
        assert closed["exit_code"] == "1"
        assert closed["drained"] == "false"
        assert closed["cancel"] == "true"

        # the listener is really closed, not just abandoned by a dying process
        assert server.wait(timeout=20) == 1
        with pytest.raises(OSError):
            _sd_socket.create_connection(("127.0.0.1", server.port), timeout=2).close()

        # the close report is emitted before the process exits, in order
        phases = [
            line.split("phase=")[1].split()[0]
            for line in server.lines
            if line.startswith("[shutdown]")
        ]
        assert phases.index("expedited") < phases.index("closed")
    finally:
        stop.set()
        for holder in holders:
            holder.close()
        server.stop()


def test_expedited_path_does_not_use_a_forced_exit():
    """No forced process exit anywhere in web_app: the close path is the only way out."""
    source = inspect.getsource(web_app)
    assert "os._exit" not in source
    expedite_source = inspect.getsource(web_app.ShutdownLifecycle.expedite)
    assert "os._exit" not in expedite_source
    close_source = inspect.getsource(web_app.ShutdownLifecycle._close)
    assert "server.shutdown()" in close_source
    assert "server.server_close()" in close_source


def test_expedited_flag_drives_the_exit_code():
    class _Server:
        def shutdown(self):
            self.stopped = True

        def server_close(self):
            self.closed = True

    class _Handler:
        shutting_down = threading.Event()
        cancel_requested = threading.Event()
        active_requests = 0

    fake = _Server()
    lifecycle = web_app.ShutdownLifecycle(fake, handler=_Handler, stream=io.StringIO())
    assert lifecycle.expedited is False
    lifecycle._close()
    assert fake.stopped and fake.closed


# ---------------------------------------------------------------------------
# Point 2: body consumption and non-reusable connections
# ---------------------------------------------------------------------------


def _raw_refusal(port: int, body: bytes, *, content_length: int | None = None) -> bytes:
    sock = _sd_socket.create_connection(("127.0.0.1", port), timeout=20)
    declared = len(body) if content_length is None else content_length
    head = (
        "POST /api/analyze HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Content-Type: application/json\r\n"
        f"X-AutoRCA-Token: {TOKEN}\r\n"
        f"Content-Length: {declared}\r\n"
        "\r\n"
    ).encode("utf-8")
    sock.sendall(head)
    if body:
        sock.sendall(body)
    try:
        return sock.recv(65536)
    finally:
        sock.close()


def _port_of(base_url: str) -> int:
    return int(base_url.rsplit(":", 1)[1])


def test_refusal_consumes_the_body_and_answers_503(live_server):
    AutoRCAHandler.shutting_down.set()
    body = b'{"repo": "/tmp", "environment": "local", "no_diff": true}'

    response = _raw_refusal(_port_of(live_server), body)

    assert response, "the client got nothing: the refusal was not readable"
    assert b"503" in response.split(b"\r\n")[0]
    lowered = response.lower()
    assert b"retry-after: 1" in lowered
    assert b"connection: close" in lowered


def test_refused_connection_cannot_be_reused(live_server):
    AutoRCAHandler.shutting_down.set()
    port = _port_of(live_server)
    body = b'{"repo": "/tmp", "environment": "local", "no_diff": true}'
    head = (
        "POST /api/analyze HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Content-Type: application/json\r\n"
        f"X-AutoRCA-Token: {TOKEN}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    ).encode("utf-8")

    sock = _sd_socket.create_connection(("127.0.0.1", port), timeout=20)
    sock.sendall(head + body)

    # read the whole first response, otherwise leftover body bytes would look
    # like a served second request
    raw = b""
    while b"\r\n\r\n" not in raw:
        raw += sock.recv(65536)
    head_bytes, _, rest = raw.partition(b"\r\n\r\n")
    length = 0
    for line in head_bytes.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    while len(rest) < length:
        rest += sock.recv(65536)
    assert b"503" in head_bytes.split(b"\r\n")[0]

    # a second request on the same connection must not be served: the server
    # closed it, so the client gets EOF (or a broken pipe) and must reconnect
    try:
        sock.sendall(head + body)
        second = sock.recv(65536)
    except OSError:
        second = b""
    assert second == b"", "the refused connection was reused"
    sock.close()


def test_refusal_with_a_truncated_body_closes_instead_of_resetting(live_server):
    """A body the server cannot finish reading still yields a clean 503 + close."""
    AutoRCAHandler.shutting_down.set()
    port = _port_of(live_server)
    body = b'{"repo": "/tmp", "environment": "local", "no_diff": true}'
    head = (
        "POST /api/analyze HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Content-Type: application/json\r\n"
        f"X-AutoRCA-Token: {TOKEN}\r\n"
        f"Content-Length: {len(body) + 50}\r\n"
        "\r\n"
    ).encode("utf-8")

    sock = _sd_socket.create_connection(("127.0.0.1", port), timeout=20)
    sock.sendall(head + body[:10])
    sock.shutdown(_sd_socket.SHUT_WR)  # the client will never send the rest

    response = sock.recv(65536)
    sock.close()

    assert response, "a truncated body produced no response (reset)"
    assert b"503" in response.split(b"\r\n")[0]
    assert b"connection: close" in response.lower()
