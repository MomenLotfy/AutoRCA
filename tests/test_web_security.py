"""
tests/test_web_security.py
-----------------------------------------------------------------------------
الواجهة كانت بلا مصادقة وبلا حد للطلبات، وبتقبل أي مسار محلي. الاختبارات
هنا تثبت أن التوكن مطلوب عند ضبطه، وأن الحد يعمل، وأن المسارات خارج
الجذور المسموحة تُرفض، وأن الخادم يرفض الاستماع للعالم بلا حماية.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from web_app import AutoRCAHandler, RateLimiter, WebSettings, load_settings, main


def _post(base_url: str, payload: dict, headers: dict | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}")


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


def test_request_without_token_is_rejected(make_server):
    base_url = make_server(token="s3cret")
    status, body = _post(base_url, {"repo": "/tmp"})
    assert status == 401
    assert "access token" in body["error"]


def test_request_with_wrong_token_is_rejected(make_server):
    base_url = make_server(token="s3cret")
    status, _ = _post(base_url, {"repo": "/tmp"}, headers={"X-AutoRCA-Token": "nope"})
    assert status == 401


def test_request_with_correct_token_reaches_the_handler(make_server):
    base_url = make_server(token="s3cret")
    status, body = _post(base_url, {}, headers={"Authorization": "Bearer s3cret"})
    # وصل للتحقق من المدخلات بدل أن يُرفض بـ 401
    assert status == 400
    assert "real Git repository" in body["error"]


def test_rate_limit_returns_429_after_the_configured_number(make_server):
    base_url = make_server(token="s3cret", rate_limit=2, rate_window_seconds=60)
    headers = {"X-AutoRCA-Token": "s3cret"}

    assert _post(base_url, {}, headers=headers)[0] == 400
    assert _post(base_url, {}, headers=headers)[0] == 400
    status, body = _post(base_url, {}, headers=headers)
    assert status == 429
    assert "Too many analyses" in body["error"]


def test_rate_limiter_reports_retry_after():
    limiter = RateLimiter()
    assert limiter.hit("client", limit=1, window_seconds=60, now=0.0) == (True, 0.0)
    allowed, retry_after = limiter.hit("client", limit=1, window_seconds=60, now=5.0)
    assert allowed is False
    assert retry_after == pytest.approx(55.0)


def test_path_outside_allowed_roots_is_rejected(make_server, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    # مستودع Git حقيقي داخل الجذر المسموح، عشان الاختبار يوصل لفحص مسار
    # ملف الـ traceback بدل ما يفشل عند فحص المستودع نفسه.
    subprocess.run(["git", "init", "-q", str(allowed)], check=True, capture_output=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    base_url = make_server(token="s3cret", allowed_roots=(allowed.resolve(),))
    status, body = _post(
        base_url,
        {"repo": str(allowed), "environment": "local", "traceback": str(outside)},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    # من 5B الرسالة موحدة: مفيش تفريق بين "برّه الجذور" و"مش موجود" ولا
    # أي مسار في الرد.
    assert status == 400
    assert body["error"] == "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."
    assert str(outside) not in json.dumps(body)


def test_get_serves_security_headers(make_server):
    base_url = make_server()
    with urllib.request.urlopen(f"{base_url}/") as response:
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert "default-src 'self'" in response.headers["Content-Security-Policy"]


def test_load_settings_reads_environment(monkeypatch):
    monkeypatch.setenv("AUTORCA_WEB_HOST", "0.0.0.0")
    monkeypatch.setenv("AUTORCA_WEB_TOKEN", "abc")
    monkeypatch.setenv("AUTORCA_RATE_LIMIT", "3")
    monkeypatch.setenv("AUTORCA_RATE_WINDOW_SECONDS", "30")
    monkeypatch.setenv("AUTORCA_ALLOWED_ROOTS", "/srv/repos:/srv/logs")

    settings = load_settings()
    assert settings.host == "0.0.0.0"
    assert settings.token == "abc"
    assert settings.rate_limit == 3
    assert settings.rate_window_seconds == 30
    assert [str(path) for path in settings.allowed_roots] == ["/srv/repos", "/srv/logs"]
    assert settings.is_loopback is False


def test_public_bind_without_token_refuses_to_start(monkeypatch, capsys):
    monkeypatch.setenv("AUTORCA_WEB_HOST", "0.0.0.0")
    monkeypatch.delenv("AUTORCA_WEB_TOKEN", raising=False)
    monkeypatch.delenv("AUTORCA_ALLOWED_ROOTS", raising=False)

    assert main() == 2
    assert "AUTORCA_WEB_TOKEN" in capsys.readouterr().err


def test_public_bind_without_allowed_roots_refuses_to_start(monkeypatch, capsys):
    monkeypatch.setenv("AUTORCA_WEB_HOST", "0.0.0.0")
    monkeypatch.setenv("AUTORCA_WEB_TOKEN", "abc")
    monkeypatch.delenv("AUTORCA_ALLOWED_ROOTS", raising=False)

    assert main() == 2
    assert "AUTORCA_ALLOWED_ROOTS" in capsys.readouterr().err


# =============================================================================
# 5B — الويب بيقرأ من طبقة الوصول بس
# =============================================================================
import ast
import os
import stat
import subprocess
from pathlib import Path

import access
import web_app


def _token_server(make_server, tmp_path, **overrides):
    """خادم بجذور مسموحة وتوكن، جاهز لطلبات التحليل."""
    root = tmp_path / "repos"
    root.mkdir(exist_ok=True)
    overrides.setdefault("token", "s3cret")
    overrides.setdefault("allowed_roots", (root,))
    return make_server(**overrides), root


def _repo(root: Path) -> Path:
    """مستودع git حقيقي: من 5D الـcollector بيتحقق من هوية المستودع بـgit نفسه."""
    repo = root / "repo"
    repo.mkdir(exist_ok=True)
    if not (repo / ".git").exists():
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    return repo


def test_missing_token_is_401_even_with_roots_and_valid_body(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    status, body = _post(base_url, {"repo": str(_repo(root)), "environment": "local"})
    assert status == 401
    assert "access token" in body["error"]


def test_invalid_token_is_401(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    status, _ = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local"},
        headers={"X-AutoRCA-Token": "wrong"},
    )
    assert status == 401


def test_valid_token_reaches_the_analysis(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    log = root / "traceback.log"
    log.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    status, body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": str(log), "no_diff": True},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    assert status == 200
    assert body["deterministic"]["root_cause"] == "missing_environment_variable"


# --------------------------------------------------------------------------
# مصادر التوكن
# --------------------------------------------------------------------------
def test_token_env_wins_over_token_file(monkeypatch, tmp_path):
    token_file = tmp_path / "web.token"
    token_file.write_text("file-token-value-1234567890\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    token, path = web_app.resolve_token(
        {
            "AUTORCA_WEB_TOKEN": "env-token-value",
            "AUTORCA_WEB_TOKEN_FILE": str(token_file),
        }
    )
    assert token == "env-token-value"
    assert path is None


def test_token_file_is_used_when_set_explicitly(tmp_path):
    token_file = tmp_path / "web.token"
    token_file.write_text("explicit-file-token-1234567890\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    token, path = web_app.resolve_token({"AUTORCA_WEB_TOKEN_FILE": str(token_file)})
    assert token == "explicit-file-token-1234567890"
    assert path == token_file


def test_default_token_file_is_generated_under_xdg_runtime_dir(tmp_path):
    env = {"XDG_RUNTIME_DIR": str(tmp_path)}
    token, path = web_app.resolve_token(env)
    assert path == tmp_path / "autorca" / "web.token"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert len(token) >= web_app.TOKEN_FILE_MIN_LENGTH
    # الملف اللي اتولّد هو اللي بيتقرأ بعد كده — نفس التوكن.
    again, again_path = web_app.resolve_token(env)
    assert again == token and again_path == path


def test_token_file_with_wide_permissions_is_refused(tmp_path):
    token_file = tmp_path / "web.token"
    token_file.write_text("permission-test-token-1234567890\n", encoding="utf-8")
    os.chmod(token_file, 0o644)
    with pytest.raises(web_app.TokenConfigError):
        web_app.resolve_token({"AUTORCA_WEB_TOKEN_FILE": str(token_file)})


def test_token_file_symlink_is_refused(tmp_path):
    real = tmp_path / "real.token"
    real.write_text("symlink-token-1234567890\n", encoding="utf-8")
    os.chmod(real, 0o600)
    link = tmp_path / "link.token"
    os.symlink(real, link)
    with pytest.raises(web_app.TokenConfigError):
        web_app.resolve_token({"AUTORCA_WEB_TOKEN_FILE": str(link)})


def test_missing_explicit_token_file_is_refused(tmp_path):
    with pytest.raises(web_app.TokenConfigError):
        web_app.resolve_token({"AUTORCA_WEB_TOKEN_FILE": str(tmp_path / "absent.token")})


def test_short_token_file_is_refused(tmp_path):
    token_file = tmp_path / "web.token"
    token_file.write_text("short\n", encoding="utf-8")
    os.chmod(token_file, 0o600)
    with pytest.raises(web_app.TokenConfigError):
        web_app.resolve_token({"AUTORCA_WEB_TOKEN_FILE": str(token_file)})


# --------------------------------------------------------------------------
# بدء التشغيل: الجذور إلزامية، والتوكن ما بيتطبعش
# --------------------------------------------------------------------------
def test_loopback_startup_refuses_without_allowed_roots(monkeypatch, capsys):
    monkeypatch.setenv("AUTORCA_WEB_HOST", "127.0.0.1")
    monkeypatch.setenv("AUTORCA_WEB_TOKEN", "abc")
    monkeypatch.delenv("AUTORCA_ALLOWED_ROOTS", raising=False)

    assert web_app.main() == 2
    assert "AUTORCA_ALLOWED_ROOTS" in capsys.readouterr().err


def test_startup_prints_roots_and_token_path_but_never_the_token(monkeypatch, capsys, tmp_path):
    root = tmp_path / "repos"
    root.mkdir()
    monkeypatch.setenv("AUTORCA_ALLOWED_ROOTS", str(root))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.delenv("AUTORCA_WEB_TOKEN", raising=False)
    monkeypatch.delenv("AUTORCA_WEB_TOKEN_FILE", raising=False)
    token, token_path = web_app.resolve_token()

    class _FakeServer:
        def __init__(self, address, handler):
            self.address = address

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    monkeypatch.setattr(web_app, "ThreadingHTTPServer", _FakeServer)
    assert web_app.main() == 0

    captured = capsys.readouterr()
    assert str(root.resolve()) in captured.out
    assert str(token_path) in captured.out
    assert token not in captured.out
    assert token not in captured.err


# --------------------------------------------------------------------------
# مسارات: برّه الجذور، تلاعب، symlink، حجم، ملف خاص، رسالة موحدة
# --------------------------------------------------------------------------
def test_absolute_path_outside_allowed_roots_is_denied(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    outside = tmp_path / "outside.log"
    outside.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    status, body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": str(outside), "no_diff": True},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    assert status == 400
    assert body["error"] == "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."


def test_path_traversal_is_denied_with_the_same_message(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    traversal = f"{root}/../outside.log"
    status, body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": traversal, "no_diff": True},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    assert status == 400
    assert body["error"] == "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."


def test_symlink_traversal_is_denied(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    secret = tmp_path / "secret.log"
    secret.write_text("top secret\n", encoding="utf-8")
    link = root / "link.log"
    os.symlink(secret, link)

    status, body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": str(link), "no_diff": True},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    assert status == 400
    assert body["error"] == "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."


def test_oversized_file_is_413(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path, max_file_bytes=64)
    big = root / "big.log"
    big.write_text("x" * 65, encoding="utf-8")

    status, body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": str(big), "no_diff": True},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    assert status == 413
    assert body["error"] == "The file is larger than the allowed limit."


def test_special_file_is_denied(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    fifo = root / "pipe.fifo"
    os.mkfifo(str(fifo))

    status, body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": str(fifo), "no_diff": True},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    assert status == 400
    assert body["error"] == "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."


def test_denial_responses_do_not_disclose_which_reason_applied(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    outside = tmp_path / "exists.log"
    outside.write_text("x\n", encoding="utf-8")
    missing = root / "missing.log"

    headers = {"X-AutoRCA-Token": "s3cret"}
    outside_status, outside_body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": str(outside), "no_diff": True},
        headers=headers,
    )
    missing_status, missing_body = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local", "traceback": str(missing), "no_diff": True},
        headers=headers,
    )

    assert outside_status == missing_status == 400
    assert outside_body == missing_body
    assert "/" not in json.dumps(outside_body)


# --------------------------------------------------------------------------
# تحقق الطلب: Host / Origin / Content-Type / الحدود
# --------------------------------------------------------------------------
def test_unexpected_host_header_is_refused(make_server, tmp_path):
    base_url, _ = _token_server(make_server, tmp_path)
    status, _ = _post(
        base_url,
        {"repo": "/tmp"},
        headers={"X-AutoRCA-Token": "s3cret", "Host": "evil.example.com"},
    )
    assert status == 421


def test_cross_origin_request_is_refused(make_server, tmp_path):
    base_url, _ = _token_server(make_server, tmp_path)
    status, _ = _post(
        base_url,
        {"repo": "/tmp"},
        headers={"X-AutoRCA-Token": "s3cret", "Origin": "https://evil.example.com"},
    )
    assert status == 403


def test_same_origin_request_is_allowed(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path)
    status, _ = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local"},
        headers={"X-AutoRCA-Token": "s3cret", "Origin": base_url},
    )
    assert status == 400  # عدّى فحص الأصل ووصل للتحقق من المدخلات


def test_non_json_content_type_is_refused(make_server, tmp_path):
    base_url, _ = _token_server(make_server, tmp_path)
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=b'{"repo": "/tmp"}',
        headers={"Content-Type": "text/plain", "X-AutoRCA-Token": "s3cret"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)
    assert error.value.code == 415


def test_authentication_runs_before_the_rate_limit(make_server, tmp_path):
    base_url, root = _token_server(make_server, tmp_path, rate_limit=2, rate_window_seconds=60)
    for _ in range(12):
        status, _ = _post(base_url, {"repo": "/tmp"}, headers={"X-AutoRCA-Token": "wrong"})
        assert status == 401

    status, _ = _post(
        base_url,
        {"repo": str(_repo(root)), "environment": "local"},
        headers={"X-AutoRCA-Token": "s3cret"},
    )
    assert status == 400  # مش 429: الطلبات المرفوضة ما استهلكتش الحصة


def test_oversized_request_body_is_413(make_server, tmp_path):
    base_url, _ = _token_server(make_server, tmp_path)
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=b"x" * (web_app.MAX_REQUEST_BYTES + 10),
        headers={"Content-Type": "application/json", "X-AutoRCA-Token": "s3cret"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)
    assert error.value.code == 413


def test_concurrency_limit_returns_503(make_server, tmp_path):
    base_url, _ = _token_server(make_server, tmp_path)
    held = []
    try:
        for _ in range(web_app.MAX_CONCURRENT_ANALYSES):
            AutoRCAHandler.concurrency.acquire()
            held.append(1)
        status, body = _post(
            base_url,
            {"repo": "/tmp"},
            headers={"X-AutoRCA-Token": "s3cret"},
        )
        assert status == 503
        assert "maximum number of analyses" in body["error"]
    finally:
        for _ in held:
            AutoRCAHandler.concurrency.release()


# --------------------------------------------------------------------------
# اختبار انحدار: الويب ما بيفتحش ملفات بنفسه
# --------------------------------------------------------------------------
def test_web_reads_sources_through_the_access_policy(monkeypatch, tmp_path):
    """لو الويب قرأ الملف بنفسه، الخطاف ده ما هيتنادى ومحتوى الملف ما هيظهرش."""
    recorded = []
    original = access.AccessPolicy.open_text

    def _record(self, requested):
        recorded.append(requested)
        return original(self, requested)

    monkeypatch.setattr(access.AccessPolicy, "open_text", _record)

    root = tmp_path / "repos"
    root.mkdir()
    repo = root / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    log = root / "traceback.log"
    log.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    settings = web_app.WebSettings(host="127.0.0.1", token="t", allowed_roots=(root,))
    result = web_app.analyze_incident(
        {"repo": str(repo), "environment": "local", "traceback": str(log), "no_diff": True},
        settings,
    )
    assert result["deterministic"]["root_cause"] == "missing_environment_variable"
    assert str(log) in recorded


def test_web_module_has_no_direct_path_reads():
    """
    فحص AST على web_app.py: ممنوع open() المدمج، وممنوع
    Path.read_text/read_bytes/open. قراءة الملفات بتمر على access بس.
    (os.open مسموح في كود ملف التوكن فقط — مش بيانات مستخدم.)
    """
    tree = ast.parse(Path(web_app.__file__).read_text(encoding="utf-8"))
    offences = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "open":
            offences.append(("open", node.lineno))
        elif isinstance(func, ast.Attribute) and func.attr in {"read_text", "read_bytes"}:
            offences.append((func.attr, node.lineno))
        elif isinstance(func, ast.Attribute) and func.attr == "open":
            receiver = func.value
            if not (isinstance(receiver, ast.Name) and receiver.id == "os"):
                offences.append(("path.open", node.lineno))
    assert offences == []


def test_resolve_input_path_is_gone():
    """الدالة القديمة اللي كانت بتقرأ مسارات مباشرة اتشالت."""
    assert not hasattr(web_app, "resolve_input_path")
