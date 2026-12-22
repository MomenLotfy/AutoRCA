"""
tests/test_fd_hygiene.py
-----------------------------------------------------------------------------
انحدار تسريب الـfile descriptors: كل `AuthorizedFile`/`AuthorizedDir` بيتقفل.

القياس بيحصل في عملية معزولة (`subprocess`) عشان عدّ `/proc/self/fd` ما
يتلوثش بأي fd بتعمله pytest أو أي اختبار قبله. السكربت بيشغّل الخادم بنفسه،
بيسخّن، بيعدّ، بينفّذ الطلبات، وبيعدّ تاني، وبيطبع الفرق.

لو `/proc/self/fd` مش متاح، الاختبار بيتخطى بسبب واضح (مش بصمت).
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from cli.main import build_arg_parser, run_analyze

REPO_ROOT = Path(__file__).resolve().parents[1]
REQUESTS = 10

FD_SCRIPT = textwrap.dedent(
    """
    import gc, json, os, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
    from http.server import ThreadingHTTPServer
    from pathlib import Path

    from web_app import AutoRCAHandler, RateLimiter, WebSettings

    TOKEN = "fd-hygiene-token-0123456789"


    def count():
        return len(os.listdir("/proc/self/fd"))


    def stable_count():
        # أقل عدّ من 5 عينات: خيوط الخادم بتقفل سوكت الاتصال بعد نهاية الرد،
        # فالعدّ لحظيًا ممكن يلقط fd عابر. تسريب حقيقي بيفضل ظاهر.
        gc.collect()
        samples = []
        for _ in range(5):
            samples.append(count())
            time.sleep(0.05)
        return min(samples)


    def post(base_url, payload):
        request = urllib.request.Request(
            f"{base_url}/api/analyze",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-AutoRCA-Token": TOKEN},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request) as response:
                response.read()
                return response.status
        except urllib.error.HTTPError as error:
            error.read()
            return error.code


    def measure(base_url, payload, expected, rounds):
        status = post(base_url, payload)
        assert status == expected, f"warm-up returned {status}, expected {expected}"
        before = stable_count()
        for _ in range(rounds):
            status = post(base_url, payload)
            assert status == expected, f"request returned {status}, expected {expected}"
        return stable_count() - before


    workdir = Path(tempfile.mkdtemp())
    root = workdir / "repos"
    root.mkdir()
    repo = root / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    log = root / "traceback.log"
    log.write_text("KeyError: 'PORT'\\n", encoding="utf-8")
    outside = workdir / "outside.log"
    outside.write_text("KeyError: 'PORT'\\n", encoding="utf-8")
    outside_repo = workdir / "outside_repo"
    outside_repo.mkdir()
    subprocess.run(["git", "init", "-q", str(outside_repo)], check=True, capture_output=True)

    handler = type(
        "ScopedAutoRCAHandler",
        (AutoRCAHandler,),
        {
            "settings": WebSettings(
                host="127.0.0.1", token=TOKEN, allowed_roots=(root,), rate_limit=100000
            ),
            "limiter": RateLimiter(),
        },
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{httpd.server_port}"

    ok_payload = {
        "repo": str(repo),
        "environment": "local",
        "traceback": str(log),
        "no_diff": True,
    }
    denied_payload = {
        "repo": str(repo),
        "environment": "local",
        "traceback": str(outside),
        "no_diff": True,
    }
    denied_repo_payload = {
        "repo": str(outside_repo),
        "environment": "local",
        "no_diff": True,
    }

    result = {
        "success": measure(base_url, ok_payload, 200, int(sys.argv[1])),
        "denied_file": measure(base_url, denied_payload, 400, int(sys.argv[1])),
        "denied_repository": measure(base_url, denied_repo_payload, 400, int(sys.argv[1])),
    }
    httpd.shutdown()
    print(json.dumps(result))
    """
)


def _fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _require_proc():
    if not os.path.isdir("/proc/self/fd"):
        pytest.skip("/proc/self/fd is not available on this platform; fd counting is impossible")


def test_web_requests_do_not_leak_descriptors():
    """
    ثلاث حالات في عملية معزولة: طلب ناجح، رفض ملف، رفض مستودع. كل واحدة
    بتتقاس بعد تسخين، والفرق المطلوب صفر.
    """
    _require_proc()
    completed = subprocess.run(
        [sys.executable, "-c", FD_SCRIPT, str(REQUESTS)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    result = json.loads(completed.stdout.strip().splitlines()[-1])
    assert result == {"success": 0, "denied_file": 0, "denied_repository": 0}


def _cli_args(repo: Path, traceback_file: Path):
    return build_arg_parser().parse_args(
        [
            "analyze", "--repo", str(repo), "--environment", "production",
            "--traceback", str(traceback_file), "--no-diff",
        ]
    )


def test_cli_run_does_not_leak_descriptors(tmp_path, capsys):
    _require_proc()
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    log = repo / "traceback.log"
    log.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    assert run_analyze(_cli_args(repo, log)) == 0  # تسخين
    capsys.readouterr()

    before = _fd_count()
    for _ in range(REQUESTS):
        assert run_analyze(_cli_args(repo, log)) == 0
    capsys.readouterr()
    assert _fd_count() == before


def test_cli_denied_run_does_not_leak_descriptors(tmp_path, capsys):
    _require_proc()
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    outside = tmp_path / "outside.log"
    outside.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    assert run_analyze(_cli_args(repo, outside)) == 1
    capsys.readouterr()

    before = _fd_count()
    for _ in range(REQUESTS):
        assert run_analyze(_cli_args(repo, outside)) == 1
    capsys.readouterr()
    assert _fd_count() == before
