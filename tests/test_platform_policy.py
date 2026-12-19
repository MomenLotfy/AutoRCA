"""
tests/test_platform_policy.py
-----------------------------------------------------------------------------
اختبارات 5F — سياسة النظام: لينكس دعم كامل، ماك best-effort، ويندوز رفض
صريح **عند نقطة الدخول** (مش عند الاستيراد)، و`--help`/`--version` لسه
شغالين على نظام غير مدعوم.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from access import PlatformUnsupported
from access.platform import BEST_EFFORT_NOTICE, ensure_supported_platform

REPO_ROOT = Path(__file__).resolve().parents[1]
MESSAGE = (
    "AutoRCA requires Linux (macOS is best-effort). "
    "Windows is not supported in this version."
)


def _run(code: str, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", code, *argv],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": str(REPO_ROOT)},
    )


def test_linux_is_fully_supported():
    assert ensure_supported_platform("linux") == "linux"


def test_macos_is_best_effort_not_refused():
    assert ensure_supported_platform("darwin") == "darwin"
    assert "best-effort" in BEST_EFFORT_NOTICE


def test_windows_is_refused_with_one_message():
    with pytest.raises(PlatformUnsupported) as error:
        ensure_supported_platform("win32")
    assert str(error.value) == MESSAGE


def test_importing_access_on_windows_does_not_raise():
    completed = _run(
        "import sys; sys.platform='win32'; import access; import cli.main; import web_app;"
        "print('imports-ok')"
    )
    assert completed.returncode == 0, completed.stderr
    assert "imports-ok" in completed.stdout


def test_cli_refuses_windows_before_reading_anything():
    completed = _run(
        "import sys; sys.platform='win32';"
        "from cli.main import main;"
        "sys.exit(main(['analyze','--repo','/tmp','--environment','local','--no-diff']))"
    )
    assert completed.returncode == 2
    assert MESSAGE in completed.stderr
    assert "Traceback" not in completed.stderr


def test_web_refuses_windows_before_reading_anything():
    completed = _run(
        "import sys; sys.platform='win32';"
        "import web_app;"
        "sys.exit(web_app.main())"
    )
    assert completed.returncode == 2
    assert MESSAGE in completed.stderr
    assert "Traceback" not in completed.stderr


def test_help_still_works_on_windows():
    completed = _run(
        "import sys; sys.platform='win32';"
        "from cli.main import main;"
        "sys.exit(main(['--help']))"
    )
    assert completed.returncode == 0
    assert "usage: autorca" in completed.stdout


def test_version_still_works_on_windows():
    completed = _run(
        "import sys; sys.platform='win32';"
        "from cli.main import main;"
        "sys.exit(main(['--version']))"
    )
    assert completed.returncode == 0
    assert completed.stdout.strip().startswith("autorca ")
