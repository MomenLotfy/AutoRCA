"""
tests/test_api_commit_field.py
-----------------------------------------------------------------------------
عقد الـ API لحقل commit في POST /api/analyze.

الخادم بيفرّق بين خمس حالات، ومن غير أي تحويل ضمني بـ str():
    الحقل مش موجود  → السلوك الافتراضي (diff آخر commit)
    الحقل null      → زي "مش موجود" بالظبط
    نص صالح         → بيتحقق منه validate_commit_ref ويتبعت لـ GitCollector
    نص فاضي/مسافات  → 400
    أي نوع تاني     → 400 (رقم، بوليان، لستة، أوبجكت)

كل اختبار رفض بيتأكد كمان إن GitCollector ما اتناداش أصلًا، وإن no_diff
مش بيفتح باب للتحقق إنه يتخطى.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import json
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import web_app
from access import AccessPolicy
from collectors.git_collector import GitCollector as RealGitCollector
from web_app import AutoRCAHandler, RateLimiter, WebSettings


TEST_TOKEN = "test-token-for-api-commit-field"


def _run_git(repo_path: Path, *args: str) -> None:
    result = subprocess.run(["git", "-C", str(repo_path), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.fixture()
def real_git_repo(tmp_path) -> Path:
    repo = tmp_path / "incident_repo"
    repo.mkdir()
    _run_git(repo, "init", "-q")
    _run_git(repo, "config", "user.email", "test@local")
    _run_git(repo, "config", "user.name", "Test")
    env_file = repo / ".env"
    env_file.write_text("DEBUG=true\nPORT=8000\nSECRET_KEY=xyz\n", encoding="utf-8")
    _run_git(repo, "add", "-A")
    _run_git(repo, "commit", "-q", "-m", "Initial working deployment")
    env_file.write_text("DEBUG=true\nSECRET_KEY=xyz\n", encoding="utf-8")
    _run_git(repo, "add", "-A")
    _run_git(repo, "commit", "-q", "-m", "Remove PORT by mistake")
    return repo


@pytest.fixture()
def traceback_file(tmp_path) -> Path:
    path = tmp_path / "real_traceback.txt"
    path.write_text("KeyError: 'PORT'\n", encoding="utf-8")
    return path


@pytest.fixture()
def api(monkeypatch, tmp_path):
    """خادم حقيقي مع GitCollector مُسجِّل: بيثبت مين اتنادى ومين لأ.

    من 5B الخادم بيلزم توكن وجذور مسموحة، فالاختبار بيمرر الاتنين (المستودع
    وملف الـtraceback الاتنين جوه tmp_path).
    """
    calls: list = []

    class RecordingGitCollector:
        def __init__(self, repo_path):
            calls.append(("__init__", str(repo_path)))
            self._inner = RealGitCollector(repo_path)

        def __getattr__(self, name):
            calls.append((name,))
            return getattr(self._inner, name)

    monkeypatch.setattr(web_app, "GitCollector", RecordingGitCollector)

    handler = type(
        "ScopedAutoRCAHandler",
        (AutoRCAHandler,),
        {
            "settings": WebSettings(
                host="127.0.0.1",
                token=TEST_TOKEN,
                allowed_roots=(tmp_path,),
            ),
            "limiter": RateLimiter(),
        },
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", calls
    finally:
        server.shutdown()
        thread.join()


def _post(base_url: str, payload: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-AutoRCA-Token": TEST_TOKEN},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}")


def _head_sha(repo: Path) -> str:
    policy = AccessPolicy.from_roots([str(repo.parent)], max_bytes=8 * 1024 * 1024)
    return RealGitCollector(policy.open_dir(str(repo))).resolve_commit_sha("HEAD")


# =============================================================================
# الحقل مش موجود / null — السلوك الافتراضي
# =============================================================================


def test_absent_commit_uses_the_default_behaviour(api, real_git_repo, traceback_file):
    base_url, calls = api
    status, body = _post(
        base_url,
        {"repo": str(real_git_repo), "environment": "local", "traceback": str(traceback_file)},
    )

    assert status == 200
    assert body["deterministic"]["commit_sha"] == _head_sha(real_git_repo)
    assert calls, "GitCollector لازم يتنادى في الحالة الافتراضية"


def test_null_commit_means_not_specified(api, real_git_repo, traceback_file):
    base_url, calls = api
    status, body = _post(
        base_url,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "traceback": str(traceback_file),
            "commit": None,
        },
    )

    assert status == 200
    assert body["deterministic"]["commit_sha"] == _head_sha(real_git_repo)
    assert calls


# =============================================================================
# نص صالح
# =============================================================================


def test_valid_commit_sha_is_accepted(api, real_git_repo, traceback_file):
    base_url, calls = api
    sha = _head_sha(real_git_repo)

    status, body = _post(
        base_url,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "traceback": str(traceback_file),
            "commit": sha,
        },
    )

    assert status == 200
    assert body["deterministic"]["commit_sha"] == sha
    assert ("collect_diff",) in calls


def test_commit_is_trimmed_before_use(api, real_git_repo, traceback_file):
    base_url, calls = api
    sha = _head_sha(real_git_repo)

    status, body = _post(
        base_url,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "traceback": str(traceback_file),
            "commit": f"  {sha}  ",
        },
    )

    assert status == 200
    assert body["deterministic"]["commit_sha"] == sha


# =============================================================================
# نص فاضي أو مسافات — 400
# =============================================================================


@pytest.mark.parametrize("value", ["", "   ", "\t", "\n"])
def test_empty_or_whitespace_commit_is_rejected(api, real_git_repo, value):
    base_url, calls = api
    status, body = _post(
        base_url,
        {"repo": str(real_git_repo), "environment": "local", "commit": value},
    )

    assert status == 400
    assert "empty" in body["error"]
    assert calls == [], "GitCollector ما ينفعش يتنادى على مدخل فاضي"


# =============================================================================
# أنواع غير نصية — 400
# =============================================================================


@pytest.mark.parametrize(
    "value, type_name",
    [
        (123, "int"),
        (0, "int"),
        (True, "bool"),
        (False, "bool"),
        ([], "list"),
        (["HEAD"], "list"),
        ({}, "dict"),
        ({"sha": "HEAD"}, "dict"),
        (1.5, "float"),
    ],
)
def test_non_string_commit_is_rejected(api, real_git_repo, value, type_name):
    base_url, calls = api
    status, body = _post(
        base_url,
        {"repo": str(real_git_repo), "environment": "local", "commit": value},
    )

    assert status == 400
    assert type_name in body["error"]
    assert calls == [], f"قيمة من نوع {type_name} وصلت لـ GitCollector"


# =============================================================================
# قيمة خبيثة على شكل option — 400 ومفيش ملف
# =============================================================================


def test_option_like_commit_is_rejected(api, real_git_repo, tmp_path):
    base_url, calls = api
    probe = tmp_path / "api-probe-outside.diff"

    status, body = _post(
        base_url,
        {"repo": str(real_git_repo), "environment": "local", "commit": f"--output={probe}"},
    )

    assert status == 400
    assert "--output" in body["error"]
    assert calls == []
    assert not probe.exists()


# =============================================================================
# no_diff مش بيفتح باب لتخطي التحقق
# =============================================================================


@pytest.mark.parametrize("value", ["", "   ", 123, True, [], {}])
def test_no_diff_does_not_bypass_type_or_empty_validation(api, real_git_repo, value):
    base_url, calls = api
    status, body = _post(
        base_url,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "commit": value,
            "no_diff": True,
        },
    )

    assert status == 400
    assert calls == []


def test_no_diff_does_not_bypass_option_validation(api, real_git_repo, tmp_path):
    base_url, calls = api
    probe = tmp_path / "no-diff-probe.diff"

    status, body = _post(
        base_url,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "commit": f"--output={probe}",
            "no_diff": True,
        },
    )

    assert status == 400
    assert calls == []
    assert not probe.exists()


def test_no_diff_with_valid_commit_still_works(api, real_git_repo, traceback_file):
    base_url, calls = api
    sha = _head_sha(real_git_repo)

    status, body = _post(
        base_url,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "commit": sha,
            "traceback": str(traceback_file),
            "no_diff": True,
        },
    )

    assert status == 200
    assert body["deterministic"]["commit_sha"] == sha
    assert ("collect_diff",) not in calls
