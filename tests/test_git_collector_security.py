"""
tests/test_git_collector_security.py
-----------------------------------------------------------------------------
اختبارات انحدار (regression) لثغرة Git argument injection في GitCollector.

الثغرة: قيمة الـ commit كانت بتتحوّل لـ argv زي ما هي، فأي قيمة بتبدأ بـ
"-" كان git بيفسرها كـ option مش كـ revision — و --output=<path> كان بيخلي
git يكتب ملف خارج أي مسار مسموح، والاستدعاء كان بيرجّع "diff فاضي" بدل ما
يرفض المدخل.

كل اختبار هنا بيبني git repository حقيقي في tmp_path وبيستخدم ملفات مؤقتة،
ومش بيلمس المستودع الحقيقي ولا أي ملف خارجه.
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

from cli.main import build_arg_parser, run_analyze
from collectors.git_collector import (
    GitCollector,
    GitCollectorError,
    GitRefValidationError,
    validate_commit_ref,
)
from access import AccessPolicy
from web_app import AutoRCAHandler, RateLimiter, WebSettings


def _run_git(repo_path: Path, *args: str) -> None:
    result = subprocess.run(["git", "-C", str(repo_path), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def _collector(path, *, env=None) -> GitCollector:
    """GitCollector على دليل مفوّض من طبقة الوصول (عقد 5D)."""
    policy = AccessPolicy.from_roots([str(Path(path).parent)], max_bytes=8 * 1024 * 1024)
    return GitCollector(policy.open_dir(str(path)), env=env)


@pytest.fixture()
def real_git_repo(tmp_path) -> Path:
    """repo حقيقي بـ commit أول (PORT موجود) وcommit تاني بيشيل PORT فعليًا."""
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
def probe_file(tmp_path) -> Path:
    """المسار اللي كانت الثغرة بتقدر تكتب فيه ملف عبر --output."""
    return tmp_path / "autorca-security-probe.diff"


@pytest.fixture()
def web_server(tmp_path):
    # من 5B الخادم بيلزم توكن وجذور مسموحة؛ الاختبار بيضبط الاتنين.
    handler = type(
        "ScopedAutoRCAHandler",
        (AutoRCAHandler,),
        {
            "settings": WebSettings(
                host="127.0.0.1",
                token="test-token-for-integration",
                allowed_roots=(tmp_path,),
            ),
            "limiter": RateLimiter(),
        },
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join()


def _post(base_url: str, payload: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-AutoRCA-Token": "test-token-for-integration",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}")


# =============================================================================
# 1) الأشكال الصحيحة لازم تفضل شغالة
# =============================================================================


def test_full_commit_sha_is_accepted(real_git_repo):
    collector = _collector(real_git_repo)
    sha = collector.resolve_commit_sha("HEAD")
    assert len(sha) == 40

    diff = collector.collect_diff(commit=sha)
    assert "diff --git" in diff
    assert "-PORT=8000" in diff


def test_abbreviated_sha_and_ref_forms_are_accepted(real_git_repo):
    collector = _collector(real_git_repo)
    full_sha = collector.resolve_commit_sha("HEAD")
    branch = collector.resolve_branch()

    for ref in (full_sha[:8], "HEAD", "HEAD~1", "HEAD^", branch):
        diff = collector.collect_diff(commit=ref)
        assert "diff --git" in diff, f"الـ ref الشرعي '{ref}' اترفض"


def test_validate_commit_ref_returns_trimmed_value():
    assert validate_commit_ref("  HEAD  ") == "HEAD"
    assert validate_commit_ref("main") == "main"
    assert validate_commit_ref("origin/main") == "origin/main"
    assert validate_commit_ref("v1.2.3") == "v1.2.3"
    assert validate_commit_ref("a" * 40) == "a" * 40


# =============================================================================
# 2) أي قيمة ممكن تتحوّل لـ git option لازم تترفض
# =============================================================================


@pytest.mark.parametrize(
    "value",
    [
        "-h",
        "--help",
        "--output=/tmp/probe.diff",
        "-c",
        "--no-index=/etc/passwd",
        "--upload-pack=touch /tmp/x",
        "-p",
    ],
)
def test_option_like_values_are_rejected(value):
    with pytest.raises(GitRefValidationError):
        validate_commit_ref(value)


@pytest.mark.parametrize(
    "value",
    [
        "HE\nAD",
        "HEAD\rX",
        "HEAD\x00",
        "HEAD; rm -rf /",
        "HEAD --output=/tmp/x",
        "$(id)",
        "`id`",
        "HEAD|cat /etc/passwd",
        "HEAD..HEAD",
        "refs/heads/x.lock",
        "",
        "   ",
    ],
)
def test_control_characters_and_unsafe_shapes_are_rejected(value):
    with pytest.raises(GitRefValidationError):
        validate_commit_ref(value)


def test_collect_diff_rejects_option_like_commit_with_clear_error(real_git_repo, probe_file):
    collector = _collector(real_git_repo)

    with pytest.raises(GitRefValidationError) as error:
        collector.collect_diff(commit=f"--output={probe_file}")

    message = str(error.value)
    assert "--output" in message
    assert "مرفوضة" in message
    # الخطأ لازم يكون عن المدخل نفسه، مش رسالة "diff فاضي" القديمة.
    assert "diff فاضي" not in message


def test_malicious_commit_creates_no_file_anywhere(real_git_repo, probe_file, tmp_path):
    collector = _collector(real_git_repo)
    before = {p for p in tmp_path.rglob("*")}

    with pytest.raises(GitRefValidationError):
        collector.collect_diff(commit=f"--output={probe_file}")

    after = {p for p in tmp_path.rglob("*")}
    assert not probe_file.exists(), "الثغرة رجعت: git كتب ملف برة المسار المسموح"
    assert before == after, f"ملفات اتغيرت: {after - before}"


def test_unknown_but_valid_commit_still_raises_collector_error(real_git_repo):
    """قيمة صالحة لكن الـ commit مش موجود: خطأ git عادي، مش خطأ تحقق."""
    collector = _collector(real_git_repo)
    with pytest.raises(GitCollectorError) as error:
        collector.collect_diff(commit="0" * 40)
    assert not isinstance(error.value, GitRefValidationError)


def test_resolve_commit_sha_rejects_option_like_ref(real_git_repo):
    collector = _collector(real_git_repo)
    with pytest.raises(GitRefValidationError):
        collector.resolve_commit_sha("--output=/tmp/probe.diff")


# =============================================================================
# 3) نفس الحماية عبر CLI و /api/analyze
# =============================================================================


def test_cli_rejects_option_like_commit(real_git_repo, probe_file, capsys):
    parser = build_arg_parser()
    # صيغة --commit=<value> عشان argparse نفسه ميرفضهاش قبل ما توصل لتحققنا.
    args = parser.parse_args([
        "analyze",
        "--repo", str(real_git_repo),
        "--environment", "production",
        f"--commit=--output={probe_file}",
    ])
    assert args.commit == f"--output={probe_file}"

    exit_code = run_analyze(args)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "غير صالحة" in captured.err
    assert not probe_file.exists()


def test_cli_rejects_short_option_like_commit(real_git_repo, capsys):
    parser = build_arg_parser()
    args = parser.parse_args([
        "analyze",
        "--repo", str(real_git_repo),
        "--environment", "production",
        "--commit=-x",
    ])

    assert run_analyze(args) == 1
    assert "غير صالحة" in capsys.readouterr().err


def test_cli_still_analyzes_a_valid_commit(real_git_repo, tmp_path, capsys):
    traceback_file = tmp_path / "real_traceback.txt"
    traceback_file.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    sha = _collector(real_git_repo).resolve_commit_sha("HEAD")

    parser = build_arg_parser()
    args = parser.parse_args([
        "analyze",
        "--repo", str(real_git_repo),
        "--allow-root", str(tmp_path),
        "--environment", "production",
        "--commit", sha,
        "--traceback", str(traceback_file),
    ])

    assert run_analyze(args) == 0


def test_api_rejects_option_like_commit(web_server, real_git_repo, probe_file):
    status, body = _post(
        web_server,
        {"repo": str(real_git_repo), "environment": "local", "commit": f"--output={probe_file}"},
    )

    assert status == 400
    assert "--output" in body["error"]
    assert not probe_file.exists()


def test_api_rejects_option_like_commit_even_with_no_diff(web_server, real_git_repo, probe_file):
    status, body = _post(
        web_server,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "commit": f"--output={probe_file}",
            "no_diff": True,
        },
    )

    assert status == 400
    assert "--output" in body["error"]
    assert not probe_file.exists()


def test_api_still_analyzes_a_valid_commit(web_server, real_git_repo, tmp_path):
    traceback_file = tmp_path / "real_traceback.txt"
    traceback_file.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    sha = _collector(real_git_repo).resolve_commit_sha("HEAD")

    status, body = _post(
        web_server,
        {
            "repo": str(real_git_repo),
            "environment": "local",
            "commit": sha,
            "traceback": str(traceback_file),
        },
    )

    assert status == 200
    assert body["deterministic"]["commit_sha"] == sha
