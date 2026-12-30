"""Wave 4b: in-memory multipart upload of web evidence sources.

Uploaded bytes are held in memory for the request only: never written
to disk, filename never used as a path. Per-file cap is
settings.max_file_bytes; total multipart body ceiling is 32 MiB.
Auth/Host/Origin/rate checks and their order are unchanged.
"""
from __future__ import annotations

import json
import socket
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import web_app
from web_app import AutoRCAHandler, RateLimiter, WebSettings

TEST_TOKEN = "wave4b-test-token"
REPO_ROOT = Path(__file__).resolve().parents[1]
INCIDENT = REPO_ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT001-10"
BOUNDARY = "autorca-test-boundary-4b"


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
        return f"http://127.0.0.1:{server.server_port}", server.server_port

    yield start

    for server, thread in started:
        server.shutdown()
        thread.join()


def _multipart(fields=(), files=()):
    """fields: (name, text); files: (name, filename, bytes)."""
    chunks = []
    for name, value in fields:
        chunks.append(
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; '
            f'name="{name}"\r\n\r\n{value}\r\n'.encode("utf-8")
        )
    for name, filename, content in files:
        chunks.append(
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; '
            f'name="{name}"; filename="{filename}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            + content + b"\r\n"
        )
    chunks.append(f"--{BOUNDARY}--\r\n".encode("utf-8"))
    return b"".join(chunks)


def _post_multipart(base_url, body, headers=None, content_type=None):
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=body,
        headers={
            "Content-Type": content_type
            or f"multipart/form-data; boundary={BOUNDARY}",
            **(headers or {}),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}")


def _auth():
    return {"X-AutoRCA-Token": TEST_TOKEN}


def _recorded_upload():
    return _multipart(
        fields=[("environment", "local")],
        files=[
            ("k8s_pod_file", "pod.json", (INCIDENT / "pod.json").read_bytes()),
            ("docker_log_file", "previous.log",
             (INCIDENT / "previous.log").read_bytes()),
        ],
    )


def test_recorded_k8s_incident_upload_diagnoses_without_repo(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    before = sorted(path.name for path in tmp_path.iterdir())
    status, body = _post_multipart(base_url, _recorded_upload(), headers=_auth())
    assert status == 200
    deterministic = body["deterministic"]
    assert deterministic["status"] == "diagnosed"
    assert deterministic["root_cause"] == "missing_environment_variable"
    assert deterministic["confidence_kind"] == "rule_weight"
    assert deterministic["repository"] is None
    assert sorted(path.name for path in tmp_path.iterdir()) == before


def test_upload_via_analyze_incident_directly(tmp_path):
    result = web_app.analyze_incident(
        {"environment": "local"},
        WebSettings(host="127.0.0.1", token=TEST_TOKEN,
                    allowed_roots=(tmp_path,)),
        uploads={
            "k8s_pod": (INCIDENT / "pod.json").read_text(encoding="utf-8"),
            "docker_log": (INCIDENT / "previous.log").read_text(encoding="utf-8"),
        },
    )
    assert result["deterministic"]["root_cause"] == "missing_environment_variable"


def test_traversal_filename_is_inert(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    body = _multipart(
        fields=[("environment", "local")],
        files=[("docker_log_file", "../../evil-wave4b.txt",
                b"starting app\nnothing failed\n")],
    )
    status, _ = _post_multipart(base_url, body, headers=_auth())
    assert status == 200
    assert not (tmp_path / "evil-wave4b.txt").exists()
    assert not (REPO_ROOT / "evil-wave4b.txt").exists()
    assert list(tmp_path.iterdir()) == []


def test_mixed_path_and_upload_same_source_is_400(make_server):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(REPO_ROOT,))
    body = _multipart(
        fields=[("environment", "local"),
                ("k8s_pod", str(INCIDENT / "pod.json"))],
        files=[("k8s_pod_file", "pod.json",
                (INCIDENT / "pod.json").read_bytes())],
    )
    status, payload = _post_multipart(base_url, body, headers=_auth())
    assert status == 400
    assert "both as a server path and as an upload" in payload["error"]


def test_unknown_and_duplicate_fields_are_400(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    unknown = _multipart(fields=[("environment", "local"), ("surprise", "x")])
    status, _ = _post_multipart(base_url, unknown, headers=_auth())
    assert status == 400
    duplicate = _multipart(
        fields=[("environment", "local"), ("environment", "staging")],
        files=[("docker_log_file", "a.log", b"hello\n")],
    )
    status, _ = _post_multipart(base_url, duplicate, headers=_auth())
    assert status == 400


def test_empty_upload_is_400_and_unchosen_file_is_ignored(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    empty = _multipart(
        fields=[("environment", "local")],
        files=[("docker_log_file", "empty.log", b"  \n")],
    )
    status, _ = _post_multipart(base_url, empty, headers=_auth())
    assert status == 400
    unchosen = _multipart(
        fields=[("environment", "local")],
        files=[("docker_log_file", "", b"")],
    )
    status, payload = _post_multipart(base_url, unchosen, headers=_auth())
    assert status == 400
    assert "No incident data" in payload["error"]


def test_oversized_upload_file_is_413(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,),
                              max_file_bytes=64)
    body = _multipart(
        fields=[("environment", "local")],
        files=[("kernel_log_file", "kernel.log", b"x" * 65)],
    )
    status, payload = _post_multipart(base_url, body, headers=_auth())
    assert status == 413
    assert payload["error"] == "The file is larger than the allowed limit."


def test_total_upload_ceiling_is_413(make_server, tmp_path, monkeypatch):
    monkeypatch.setattr(web_app, "MAX_UPLOAD_TOTAL_BYTES", 1024)
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    body = _multipart(
        fields=[("environment", "local")],
        files=[("docker_log_file", "big.log", b"x" * 2048)],
    )
    assert len(body) > 1024
    status, _ = _post_multipart(base_url, body, headers=_auth())
    assert status == 413


def _raw_post(port, head: bytes, body: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(head + body)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def test_lying_content_length_is_refused(make_server, tmp_path):
    _, port = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    body = _multipart(
        fields=[("environment", "local")],
        files=[("docker_log_file", "a.log", b"hello\n")],
    )
    head = (
        "POST /api/analyze HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n"
        f"X-AutoRCA-Token: {TEST_TOKEN}\r\n"
    ).encode("utf-8")
    response = _raw_post(
        port,
        head + f"Content-Length: {len(body) + 5000}\r\n\r\n".encode("utf-8"),
        body,
    )
    assert b" 400 " in response.split(b"\r\n", 1)[0]
    response = _raw_post(port, head + b"Content-Length: 40\r\n\r\n", body)
    assert b" 400 " in response.split(b"\r\n", 1)[0]
    response = _raw_post(
        port,
        head + b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        b"",
    )
    assert b" 400 " in response.split(b"\r\n", 1)[0]
    response = _raw_post(
        port,
        head + f"Content-Length: {len(body)}\r\n"
               f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8"),
        body,
    )
    assert b" 400 " in response.split(b"\r\n", 1)[0]


@pytest.mark.parametrize(
    "filename,content",
    [
        ("evidence.zip", b"PK\x03\x04" + b"\x00" * 32),
        ("evidence.log", b"\x1f\x8b\x08\x00" + b"\x00" * 32),
        ("evidence.tar", b"x" * 257 + b"ustar" + b"\x00" * 32),
        ("evidence.log", b"hello\x00world\n"),
        ("evidence.log", b"\xff\xfe\xfd not utf-8 \x80\x81\n"),
    ],
)
def test_binary_and_archive_uploads_are_400(make_server, tmp_path,
                                            filename, content):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    body = _multipart(
        fields=[("environment", "local")],
        files=[("docker_log_file", filename, content)],
    )
    status, _ = _post_multipart(base_url, body, headers=_auth())
    assert status == 400


def test_secret_in_upload_is_redacted(make_server, tmp_path):
    secret = "sk-wave4b-planted-secret-value"
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    traceback = (
        "Traceback (most recent call last):\n"
        '  File "/app/db.py", line 23, in connect\n'
        f"KeyError: 'DATABASE_URL' token={secret}\n"
    ).encode("utf-8")
    body = _multipart(
        fields=[("environment", "local")],
        files=[("traceback_file", "traceback.txt", traceback)],
    )
    status, payload = _post_multipart(base_url, body, headers=_auth())
    assert status in {200, 500}
    assert secret not in json.dumps(payload)


def test_upload_still_requires_token_and_host(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    status, _ = _post_multipart(base_url, _recorded_upload())
    assert status == 401
    status, _ = _post_multipart(
        base_url, _recorded_upload(),
        headers={**_auth(), "Host": "evil.example.com"},
    )
    assert status == 421
    status, _ = _post_multipart(
        base_url, _recorded_upload(),
        headers={**_auth(), "Origin": "https://evil.example.com"},
    )
    assert status == 403


def test_multipart_without_boundary_is_415(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    status, _ = _post_multipart(
        base_url, b"whatever", headers=_auth(),
        content_type="multipart/form-data",
    )
    assert status == 415
    status, _ = _post_multipart(
        base_url, b"whatever", headers=_auth(), content_type="text/plain",
    )
    assert status == 415


def test_no_diff_scalar_must_be_boolean_text(make_server, tmp_path):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    body = _multipart(
        fields=[("environment", "local"), ("no_diff", "maybe")],
        files=[("docker_log_file", "a.log", b"hello\n")],
    )
    status, _ = _post_multipart(base_url, body, headers=_auth())
    assert status == 400


def test_ui_has_upload_inputs(make_server):
    base_url, _ = make_server(token=TEST_TOKEN, allowed_roots=(REPO_ROOT,))
    with urllib.request.urlopen(f"{base_url}/") as response:
        html = response.read().decode("utf-8")
    for field in ("traceback", "ci_log", "docker_log", "k8s_pod",
                  "k8s_events", "docker_events", "kernel_log"):
        assert f'name="{field}_file" type="file"' in html
    assert "never written to disk" in html
    with urllib.request.urlopen(f"{base_url}/app.js") as response:
        js = response.read().decode("utf-8")
    assert "new FormData()" in js
    assert 'input[type="file"]' in js
