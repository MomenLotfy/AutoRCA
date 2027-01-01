"""
tests/test_cli_access.py
-----------------------------------------------------------------------------
اختبارات 5C — الـCLI بيقرأ من نفس طبقة الوصول، ومفيش مسار مفتوح:

  * الملف جوه الجذر شغال، وبرّه الجذر مرفوض برسالة موحدة (exit 1).
  * `--allow-root` بيوسّع النطاق (قابل للتكرار)، والافتراضي `--repo` بس.
  * سقف الحجم: `--max-file-bytes` ثم `AUTORCA_MAX_FILE_BYTES` ثم 8 MB،
    والسقف الصلب 64 MB بيرفض مش بيتقص.
  * الجذور بتتعرض في سطر بدء التشغيل، و`--print-roots` بيطبعها ويخرج.
  * `--help` و`--version` شغالين.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from cli.main import build_arg_parser, run_analyze

REPO_ROOT = Path(__file__).resolve().parents[1]
UNIFIED = "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."
TOO_LARGE = "The file is larger than the allowed limit."


def _run_git(repo: Path, *args: str) -> None:
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.fixture()
def incident_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "incident_repo"
    repo.mkdir()
    _run_git(repo, "init", "-q")
    _run_git(repo, "config", "user.email", "test@local")
    _run_git(repo, "config", "user.name", "Test")
    env_file = repo / ".env"
    env_file.write_text("DEBUG=true\nPORT=8000\n", encoding="utf-8")
    _run_git(repo, "add", "-A")
    _run_git(repo, "commit", "-q", "-m", "Initial working deployment")
    env_file.write_text("DEBUG=true\n", encoding="utf-8")
    _run_git(repo, "add", "-A")
    _run_git(repo, "commit", "-q", "-m", "Remove PORT by mistake")
    return repo


def _parse(*argv: str):
    return build_arg_parser().parse_args(list(argv))


def test_cli_reads_a_file_inside_the_repo_root(incident_repo, capsys):
    log = incident_repo / "traceback.log"
    log.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production",
        "--traceback", str(log),
    )
    assert run_analyze(args) == 0
    captured = capsys.readouterr()
    assert "Missing environment variable" in captured.out


def test_cli_denies_a_file_outside_the_repo_root(incident_repo, tmp_path, capsys):
    outside = tmp_path / "outside.log"
    outside.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production",
        "--traceback", str(outside),
    )
    assert run_analyze(args) == 1
    captured = capsys.readouterr()
    assert UNIFIED in captured.err
    # الرسالة الموحدة نفسها ما فيها أي مسار.
    message_lines = [line for line in captured.err.splitlines() if UNIFIED in line]
    assert message_lines == [f"[error] {UNIFIED}"]
    assert str(outside) not in message_lines[0]


def test_allow_root_widens_the_scope(incident_repo, tmp_path, capsys):
    outside = tmp_path / "outside.log"
    outside.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--allow-root", str(tmp_path),
        "--environment", "production", "--traceback", str(outside),
    )
    assert run_analyze(args) == 0
    assert "Missing environment variable" in capsys.readouterr().out


def test_allow_root_replaces_the_repo_default(incident_repo, tmp_path, capsys):
    other = tmp_path / "other"
    other.mkdir()

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--allow-root", str(other),
        "--environment", "production", "--no-diff",
    )
    assert run_analyze(args) == 1
    assert UNIFIED in capsys.readouterr().err


def test_print_roots_prints_the_resolved_roots_and_exits(incident_repo, tmp_path, capsys):
    # الافتراضي: --repo هو الجذر الوحيد.
    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production", "--print-roots",
    )
    assert run_analyze(args) == 0
    assert capsys.readouterr().out.split() == [os.path.realpath(str(incident_repo))]

    # مع --allow-root: الجذور المعلنة بتحل محل الافتراضي.
    args = _parse(
        "analyze", "--repo", str(incident_repo), "--allow-root", str(tmp_path),
        "--environment", "production", "--print-roots",
    )
    assert run_analyze(args) == 0
    assert capsys.readouterr().out.split() == [os.path.realpath(str(tmp_path))]


def test_startup_line_shows_the_allowed_roots(incident_repo, capsys):
    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production", "--no-diff",
    )
    run_analyze(args)
    captured = capsys.readouterr()
    assert "[info] allowed roots:" in captured.err
    assert os.path.realpath(str(incident_repo)) in captured.err
    assert "[info] max file bytes: 8388608" in captured.err


def test_missing_root_is_refused(tmp_path, capsys):
    args = _parse(
        "analyze", "--repo", str(tmp_path / "does-not-exist"),
        "--environment", "production", "--no-diff",
    )
    assert run_analyze(args) == 1
    assert "existing directory" in capsys.readouterr().err


# --------------------------------------------------------------------------
# سقف الحجم: العلم ثم البيئة ثم الافتراضي، والسقف الصلب
# --------------------------------------------------------------------------
def test_max_file_bytes_flag_wins_over_the_environment(incident_repo, monkeypatch, capsys):
    log = incident_repo / "traceback.log"
    log.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    monkeypatch.setenv("AUTORCA_MAX_FILE_BYTES", "10")

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production",
        "--traceback", str(log), "--max-file-bytes", "1048576",
    )
    assert run_analyze(args) == 0
    assert "Missing environment variable" in capsys.readouterr().out


def test_environment_limit_is_applied_when_the_flag_is_absent(incident_repo, monkeypatch, capsys):
    log = incident_repo / "traceback.log"
    log.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    monkeypatch.setenv("AUTORCA_MAX_FILE_BYTES", "10")

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production",
        "--traceback", str(log),
    )
    assert run_analyze(args) == 1
    assert TOO_LARGE in capsys.readouterr().err


def test_limit_above_the_hard_ceiling_is_refused(incident_repo, capsys):
    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production",
        "--no-diff", "--max-file-bytes", str(64 * 1024 * 1024 + 1),
    )
    assert run_analyze(args) == 1
    assert "67108864" in capsys.readouterr().err


def test_invalid_environment_limit_is_refused(incident_repo, monkeypatch, capsys):
    monkeypatch.setenv("AUTORCA_MAX_FILE_BYTES", "not-a-number")
    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production", "--no-diff",
    )
    assert run_analyze(args) == 1
    assert "AUTORCA_MAX_FILE_BYTES" in capsys.readouterr().err


# --------------------------------------------------------------------------
# symlink / hard link عبر الـCLI
# --------------------------------------------------------------------------
def test_symlink_is_denied_via_the_cli(incident_repo, tmp_path, capsys):
    secret = tmp_path / "secret.log"
    secret.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    link = incident_repo / "link.log"
    os.symlink(secret, link)

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production",
        "--traceback", str(link),
    )
    assert run_analyze(args) == 1
    assert UNIFIED in capsys.readouterr().err


def test_hard_link_is_denied_via_the_cli(incident_repo, tmp_path, capsys):
    secret = tmp_path / "secret.log"
    secret.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    link = incident_repo / "hard.log"
    os.link(secret, link)

    args = _parse(
        "analyze", "--repo", str(incident_repo), "--environment", "production",
        "--traceback", str(link),
    )
    assert run_analyze(args) == 1
    assert UNIFIED in capsys.readouterr().err


# --------------------------------------------------------------------------
# --help و --version
# --------------------------------------------------------------------------
def _cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "cli.main", *argv],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_help_works():
    completed = _cli("--help")
    assert completed.returncode == 0
    assert "autorca" in completed.stdout


def test_analyze_help_documents_the_new_flags():
    completed = _cli("analyze", "--help")
    assert completed.returncode == 0
    assert "--allow-root" in completed.stdout
    assert "--max-file-bytes" in completed.stdout
    assert "--print-roots" in completed.stdout


def test_version_works():
    completed = _cli("--version")
    assert completed.returncode == 0
    assert completed.stdout.strip().startswith("autorca ")
