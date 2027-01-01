"""
tests/test_error_hygiene.py
-----------------------------------------------------------------------------
اختبارات 5E — قنوات التسريب. كل اختبار هنا **سلبي**: بيثبت إن المعلومة
الحساسة مش موجودة في المخرجات، مش بس إن الطلب فشل.

  * أي رد ويب فيه مسار مطلق أو `errno` أو `[Errno` = فشل.
  * السجل ما فيهوش التوكن، ولا الـquery string، ولا أي مسار مطلق.
  * خطأ غير متوقع بيرجع رسالة واحدة + معرّف حادثة، من غير أي تفصيل.
  * أخطاء الـCLI بلا مسارات (سطر `[info] allowed roots` مستثنى لأنه إعلان
    مقصود عن الجذور المصرّح بها، مش تسريب).
  * أخطاء الـcollectors بلا مسارات.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import web_app
from access import AccessPolicy
from cli.main import build_arg_parser, run_analyze
from collectors.git_collector import GitCollector, GitCollectorError
from web_app import AutoRCAHandler, RateLimiter, WebSettings

TOKEN = "hygiene-token-0123456789abcdef"
PATH_MARKERS = ("/tmp/", "/home/", "/srv/", "/proc/", "/etc/")
ERRNO_MARKERS = ("errno", "[Errno", "ENOENT", "EACCES", "ELOOP")


def _assert_clean(text: str, where: str) -> None:
    lowered = text.lower()
    for marker in PATH_MARKERS:
        assert marker not in text, f"مسار مطلق ظهر في {where}: {marker}"
    for marker in ERRNO_MARKERS:
        assert marker.lower() not in lowered, f"تفصيل نظام ظهر في {where}: {marker}"
    assert TOKEN not in text, f"التوكن ظهر في {where}"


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
def server(tmp_path):
    root = tmp_path / "repos"
    root.mkdir()
    repo = root / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)

    handler = type(
        "ScopedAutoRCAHandler",
        (AutoRCAHandler,),
        {
            "settings": WebSettings(host="127.0.0.1", token=TOKEN, allowed_roots=(root,)),
            "limiter": RateLimiter(),
        },
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}", root, repo
    finally:
        httpd.shutdown()
        thread.join()


# =============================================================================
# ردود الويب
# =============================================================================
def test_denial_response_carries_no_path_or_errno(server):
    base_url, root, repo = server
    outside = root.parent / "outside.log"
    outside.write_text("KeyError: 'PORT'\n", encoding="utf-8")

    status, body = _post(
        base_url,
        {"repo": str(repo), "environment": "local", "traceback": str(outside), "no_diff": True},
        headers={"X-AutoRCA-Token": TOKEN},
    )
    assert status == 400
    _assert_clean(json.dumps(body, ensure_ascii=False), "رد الرفض")


def test_missing_file_response_is_byte_identical_to_outside_root(server):
    base_url, root, repo = server
    outside = root.parent / "outside.log"
    outside.write_text("x\n", encoding="utf-8")

    first = _post(
        base_url,
        {"repo": str(repo), "environment": "local", "traceback": str(outside), "no_diff": True},
        headers={"X-AutoRCA-Token": TOKEN},
    )
    second = _post(
        base_url,
        {"repo": str(repo), "environment": "local", "traceback": str(root / "absent.log"), "no_diff": True},
        headers={"X-AutoRCA-Token": TOKEN},
    )
    assert first == second


def test_unexpected_failure_returns_one_message_and_an_incident(server, monkeypatch, caplog):
    base_url, root, repo = server
    secret_path = str(root / "very-secret-name.log")

    def boom(payload, settings=None):
        raise RuntimeError(f"failed to read {secret_path} with errno 13")

    monkeypatch.setattr(web_app, "analyze_incident", boom)

    with caplog.at_level(logging.INFO, logger="autorca.web"):
        status, body = _post(
            base_url,
            {"repo": str(repo), "environment": "local", "no_diff": True},
            headers={"X-AutoRCA-Token": TOKEN},
        )

    assert status == 500
    assert body["error"] == "Analysis failed."
    assert body["incident"].startswith("INC")
    assert "very-secret-name" not in json.dumps(body)
    assert "Traceback" not in json.dumps(body)

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert "very-secret-name" not in logged
    assert str(root) not in logged
    assert body["incident"] in logged


def test_log_never_contains_the_token_or_the_query_string(server, caplog):
    base_url, root, repo = server
    with caplog.at_level(logging.INFO, logger="autorca.web"):
        request = urllib.request.Request(
            f"{base_url}/api/analyze?t={TOKEN}&x=1",
            data=json.dumps({"repo": str(repo), "environment": "local", "no_diff": True}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-AutoRCA-Token": TOKEN},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request):
                pass
        except urllib.error.HTTPError:
            pass

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert TOKEN not in logged
    assert "?t=" not in logged
    assert "x=1" not in logged


def test_access_denial_log_line_has_no_path(server, caplog):
    base_url, root, repo = server
    outside = root.parent / "outside.log"
    outside.write_text("x\n", encoding="utf-8")

    with caplog.at_level(logging.INFO, logger="autorca.web"):
        _post(
            base_url,
            {"repo": str(repo), "environment": "local", "traceback": str(outside), "no_diff": True},
            headers={"X-AutoRCA-Token": TOKEN},
        )

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert str(root) not in logged
    assert "outside.log" not in logged
    assert "incident=INC" in logged


def test_no_response_ever_echoes_the_token(server):
    base_url, root, repo = server
    log = root / "traceback.log"
    log.write_text("KeyError: 'PORT'\n", encoding="utf-8")

    status, body = _post(
        base_url,
        {"repo": str(repo), "environment": "local", "traceback": str(log), "no_diff": True},
        headers={"X-AutoRCA-Token": TOKEN},
    )
    assert status == 200
    assert TOKEN not in json.dumps(body)


def test_unauthorized_response_says_nothing_about_configuration(server):
    base_url, root, repo = server
    status, body = _post(base_url, {"repo": str(repo), "environment": "local"})
    assert status == 401
    text = json.dumps(body)
    _assert_clean(text, "رد 401")
    assert "token_path" not in text.lower()


# =============================================================================
# CLI
# =============================================================================
def _cli_stderr(*argv: str) -> str:
    completed = subprocess.run(
        ["python3", "-m", "cli.main", *argv],
        cwd=str(Path(__file__).resolve().parents[1]),
        capture_output=True,
        text=True,
        timeout=60,
    )
    return completed.stderr


def test_cli_denial_output_has_no_path(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    outside = tmp_path / "outside.log"
    outside.write_text("KeyError: 'PORT'\n", encoding="utf-8")

    stderr = _cli_stderr(
        "analyze", "--repo", str(repo), "--environment", "production",
        "--traceback", str(outside), "--no-diff",
    )

    error_lines = [line for line in stderr.splitlines() if not line.startswith("[info]")]
    joined = "\n".join(error_lines)
    assert "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)." in joined
    _assert_clean(joined, "stderr الـCLI")


def test_cli_git_error_has_no_path(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)

    stderr = _cli_stderr(
        "analyze", "--repo", str(repo), "--environment", "production",
        "--commit", "0" * 40, "--no-diff",
    )
    error_lines = [line for line in stderr.splitlines() if not line.startswith("[info]")]
    _assert_clean("\n".join(error_lines), "stderr الـCLI بعد فشل git")


# =============================================================================
# collectors
# =============================================================================
def test_git_collector_errors_carry_no_paths(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@l"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    (repo / "app.py").write_text("PORT = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True, capture_output=True)
    worktree = tmp_path / "worktree"
    subprocess.run(
        ["git", "-C", str(repo), "worktree", "add", "-q", str(worktree), "-b", "side"],
        check=True,
        capture_output=True,
    )

    with AccessPolicy.from_roots([str(worktree)], max_bytes=1024 * 1024) as policy:
        with pytest.raises(GitCollectorError) as error:
            GitCollector(policy.open_dir(str(worktree)))
    _assert_clean(str(error.value), "رسالة GitCollector")


def test_file_access_denial_message_is_one_constant(tmp_path):
    with AccessPolicy.from_roots([str(tmp_path)], max_bytes=1024) as policy:
        with pytest.raises(Exception) as error:
            policy.open_text(str(tmp_path / "absent.log"))
    _assert_clean(str(error.value), "رسالة AccessDenied")
