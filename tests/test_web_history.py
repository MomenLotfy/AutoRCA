"""Wave 4c: opt-in investigation history (redacted summaries only).

Off by default: no AUTORCA_HISTORY_DIR means no file, no response key,
and GET /api/history is 404 after auth. When enabled, records are
whitelist summaries of the already-redacted response: never raw
content, paths, or the token. A storage failure never loses the
diagnosis. Retention keeps the last 200 records.
"""
from __future__ import annotations

import json
import os
import stat
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import web_app
from web.history import HistoryStore
from web_app import AutoRCAHandler, RateLimiter, WebSettings

TEST_TOKEN = "wave4c-test-token"
REPO_ROOT = Path(__file__).resolve().parents[1]
INCIDENT = REPO_ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT001-10"


@pytest.fixture(autouse=True)
def _no_llm_network(monkeypatch):
    """Selected diagnoses must never reach a real model provider in tests."""

    class _FailingClient:
        def __init__(self, **kwargs) -> None:
            pass

        def generate(self, request):
            raise web_app.LLMClientError("provider unavailable in tests")

    monkeypatch.setattr(web_app, "OpenAICompatibleLLMClient", _FailingClient)


@pytest.fixture()
def make_server():
    started = []

    def start(**overrides):
        settings = WebSettings(host="127.0.0.1", **overrides)
        handler = type(
            "ScopedAutoRCAHandler",
            (AutoRCAHandler,),
            {"settings": settings, "limiter": RateLimiter()},
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        started.append((server, thread))
        return f"http://127.0.0.1:{server.server_port}"

    yield start

    for server, thread in started:
        server.shutdown()
        thread.join()


def _request(base_url, path, payload=None, headers=None):
    data = None
    request_headers = dict(headers or {})
    method = "GET"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
        method = "POST"
    request = urllib.request.Request(
        f"{base_url}{path}", data=data, headers=request_headers, method=method
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}")


def _auth():
    return {"X-AutoRCA-Token": TEST_TOKEN}


def _recorded_payload():
    return {
        "environment": "local",
        "k8s_pod": str(INCIDENT / "pod.json"),
        "docker_log": str(INCIDENT / "previous.log"),
    }


def _analyze_recorded(make_server, tmp_path, **overrides):
    base_url = make_server(
        token=TEST_TOKEN, allowed_roots=(REPO_ROOT,), **overrides
    )
    status, body = _request(
        base_url, "/api/analyze", _recorded_payload(), headers=_auth()
    )
    return base_url, status, body


def test_history_off_by_default_no_file_no_key_404(make_server, tmp_path):
    base_url, status, body = _analyze_recorded(make_server, tmp_path)
    assert status == 200
    assert body["deterministic"]["root_cause"] == "missing_environment_variable"
    assert "history" not in body
    assert list(tmp_path.iterdir()) == []
    status, payload = _request(base_url, "/api/history", headers=_auth())
    assert status == 404
    assert "not enabled" in payload["error"]


def test_history_env_parsing():
    assert web_app.load_settings({}).history_dir is None
    settings = web_app.load_settings({"AUTORCA_HISTORY_DIR": "/tmp/autorca-hist"})
    assert settings.history_dir == Path("/tmp/autorca-hist")
    with pytest.raises(web_app.AnalysisRequestError):
        web_app.load_settings({"AUTORCA_HISTORY_DIR": "relative/history"})


def test_enabled_history_stores_redacted_summary(make_server, tmp_path):
    history_dir = tmp_path / "history"
    base_url, status, body = _analyze_recorded(
        make_server, tmp_path, history_dir=history_dir
    )
    assert status == 200
    assert body["history"]["enabled"] is True
    assert body["history"]["stored"] is True
    record_id = body["history"]["id"]
    assert record_id

    history_file = history_dir / "history.jsonl"
    assert stat.S_IMODE(history_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(history_file.stat().st_mode) == 0o600
    raw = history_file.read_bytes()
    assert str(INCIDENT).encode() not in raw
    assert TEST_TOKEN.encode() not in raw
    assert b"previous.log" not in raw
    assert b"raw_reference" not in raw

    record = json.loads(raw.decode("utf-8").strip())
    assert record["id"] == record_id
    assert record["status"] == "diagnosed"
    assert record["root_cause"] == "missing_environment_variable"
    assert record["failure_type_id"] == "FT001"
    assert record["confidence_kind"] == "rule_weight"
    assert set(record["sources"]) == {"docker_log", "k8s_pod"}
    assert "repository" not in record
    assert "commit_sha" not in record

    status, payload = _request(base_url, "/api/history", headers=_auth())
    assert status == 200
    assert [r["id"] for r in payload["records"]] == [record_id]
    status, payload = _request(
        base_url, f"/api/history/{record_id}", headers=_auth()
    )
    assert status == 200
    assert payload["record"]["root_cause"] == "missing_environment_variable"


def test_history_endpoints_require_token_host_origin(make_server, tmp_path):
    base_url, status, body = _analyze_recorded(
        make_server, tmp_path, history_dir=tmp_path / "history"
    )
    assert status == 200
    record_id = body["history"]["id"]
    for path in ("/api/history", f"/api/history/{record_id}"):
        status, _ = _request(base_url, path)
        assert status == 401
        status, _ = _request(
            base_url, path, headers={**_auth(), "Host": "evil.example.com"}
        )
        assert status == 421
        status, _ = _request(
            base_url,
            path,
            headers={**_auth(), "Origin": "https://evil.example.com"},
        )
        assert status == 403


def test_traversal_and_unknown_ids_are_uniform_404(make_server, tmp_path):
    base_url, status, _body = _analyze_recorded(
        make_server, tmp_path, history_dir=tmp_path / "history"
    )
    assert status == 200
    for path in (
        "/api/history/..%2f..%2fetc%2fpasswd",
        "/api/history/%2e%2e%2fsecret",
        "/api/history/valid-but-unknown-id",
        "/api/history/short",
        "/api/history/extra/segments-here",
    ):
        status, payload = _request(base_url, path, headers=_auth())
        assert status == 404, path
        assert payload["error"] == "History record not found."


def test_planted_secret_absent_from_history_bytes(make_server, tmp_path):
    secret = "sk-wave4c-planted-secret-value"
    traceback = tmp_path / "traceback.txt"
    traceback.write_text(
        "Traceback (most recent call last):\n"
        '  File "/app/db.py", line 23, in connect\n'
        f"KeyError: 'DATABASE_URL' token={secret}\n",
        encoding="utf-8",
    )
    history_dir = tmp_path / "history"
    base_url = make_server(
        token=TEST_TOKEN, allowed_roots=(tmp_path,), history_dir=history_dir
    )
    status, body = _request(
        base_url,
        "/api/analyze",
        {"environment": "local", "traceback": str(traceback)},
        headers=_auth(),
    )
    assert status in {200, 500}
    assert body["history"]["stored"] is True
    raw = (history_dir / "history.jsonl").read_bytes()
    assert secret.encode() not in raw
    assert str(traceback).encode() not in raw
    assert secret not in json.dumps(body)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory mode bits")
def test_unwritable_history_dir_never_loses_diagnosis(make_server, tmp_path):
    history_dir = tmp_path / "history"
    history_dir.mkdir(mode=0o700)
    history_dir.chmod(0o500)
    try:
        _base_url, status, body = _analyze_recorded(
            make_server, tmp_path, history_dir=history_dir
        )
    finally:
        history_dir.chmod(0o700)
    assert status == 200
    assert body["deterministic"]["root_cause"] == "missing_environment_variable"
    assert body["history"] == {"enabled": True, "stored": False, "id": None}
    assert not (history_dir / "history.jsonl").exists()


def test_symlinked_history_dir_is_refused(make_server, tmp_path):
    target = tmp_path / "real-history"
    target.mkdir(mode=0o700)
    link = tmp_path / "linked-history"
    link.symlink_to(target, target_is_directory=True)
    _base_url, status, body = _analyze_recorded(
        make_server, tmp_path, history_dir=link
    )
    assert status == 200
    assert body["history"]["stored"] is False
    assert list(target.iterdir()) == []


def test_corrupt_last_line_is_skipped(make_server, tmp_path):
    history_dir = tmp_path / "history"
    base_url, status, body = _analyze_recorded(
        make_server, tmp_path, history_dir=history_dir
    )
    assert status == 200
    first_id = body["history"]["id"]
    with open(history_dir / "history.jsonl", "a", encoding="utf-8") as handle:
        handle.write("{corrupt partial line\n")
    status, payload = _request(base_url, "/api/history", headers=_auth())
    assert status == 200
    assert [r["id"] for r in payload["records"]] == [first_id]
    status, body = _request(
        base_url, "/api/analyze", _recorded_payload(), headers=_auth()
    )
    assert status == 200
    assert body["history"]["stored"] is True
    status, payload = _request(base_url, "/api/history", headers=_auth())
    assert status == 200
    assert len(payload["records"]) == 2
    assert payload["records"][0]["id"] == body["history"]["id"]


def test_retention_keeps_last_200(tmp_path):
    store = HistoryStore(tmp_path / "history")
    for index in range(205):
        store.append({"id": f"record-{index:04d}", "status": "abstained"})
    records = store.list_records()
    assert len(records) == 200
    assert records[0]["id"] == "record-0204"
    assert records[-1]["id"] == "record-0005"
    lines = (tmp_path / "history" / "history.jsonl").read_text(
        encoding="utf-8"
    ).splitlines()
    assert len(lines) == 200
    assert store.get_record("record-0204")["status"] == "abstained"
    assert store.get_record("../../etc/passwd") is None


def test_store_refuses_wide_permissions(tmp_path):
    history_dir = tmp_path / "history"
    history_dir.mkdir()
    history_dir.chmod(0o755)
    store = HistoryStore(history_dir)
    with pytest.raises(OSError):
        store.append({"id": "record-0001", "status": "abstained"})
    assert not (history_dir / "history.jsonl").exists()
    assert os.access(history_dir, os.W_OK)


def test_ui_has_history_panel(make_server):
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(REPO_ROOT,))
    with urllib.request.urlopen(f"{base_url}/") as response:
        html = response.read().decode("utf-8")
    assert "Investigation history" in html
    assert 'id="history-list"' in html
    assert 'id="history-refresh"' in html
    assert "never stored" in html
    with urllib.request.urlopen(f"{base_url}/app.js") as response:
        js = response.read().decode("utf-8")
    assert "/api/history" in js
    assert "loadHistory" in js
