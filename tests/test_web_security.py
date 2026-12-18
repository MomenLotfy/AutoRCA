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
    (allowed / ".git").mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("KeyError: 'PORT'\n", encoding="utf-8")

    base_url = make_server(allowed_roots=(allowed.resolve(),))
    status, body = _post(
        base_url,
        {"repo": str(allowed), "environment": "local", "traceback": str(outside)},
    )
    assert status == 400
    assert "outside the directories" in body["error"]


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
