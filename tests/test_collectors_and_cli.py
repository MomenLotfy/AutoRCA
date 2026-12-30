"""
tests/test_collectors_and_cli.py
-----------------------------------------------------------------------------
يبني git repository حقيقي مؤقت (tmp_path) بـ commit فعلي، ويشغّل
GitCollector/FileCollector/CLI عليه فعليًا — بدون أي بيانات مصطنعة.
هذا يثبت أن AutoRCA يعمل على مصادر حقيقية على القرص، وليس فقط على نصوص
مكتوبة يدويًا داخل fixtures.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from access import AccessDenied, AccessPolicy
from collectors.file_collector import FileCollector, FileCollectorError
from collectors.git_collector import GitCollector, GitCollectorError
from cli.main import build_arg_parser, run_analyze


def _run_git(repo_path: Path, *args: str) -> None:
    result = subprocess.run(["git", "-C", str(repo_path), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.fixture()
def real_git_repo(tmp_path) -> Path:
    """
    يبني repo حقيقي بـ commit أول (PORT موجود) وcommit ثانٍ حقيقي بيشيل
    PORT فعليًا عبر git، بدون أي محاكاة أو نص diff مكتوب يدويًا.
    """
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


def test_git_collector_returns_real_diff_for_last_commit(real_git_repo):
    policy = AccessPolicy.from_roots([str(real_git_repo.parent)], max_bytes=1024)
    collector = GitCollector(policy.open_dir(str(real_git_repo)))
    diff = collector.collect_diff()
    assert "-PORT=8000" in diff
    assert "diff --git" in diff


def test_git_collector_returns_real_diff_for_specific_commit(real_git_repo):
    policy = AccessPolicy.from_roots([str(real_git_repo.parent)], max_bytes=1024)
    collector = GitCollector(policy.open_dir(str(real_git_repo)))
    commit_sha = collector.resolve_commit_sha("HEAD")
    diff = collector.collect_diff(commit=commit_sha)
    assert "-PORT=8000" in diff


def test_git_collector_rejects_invalid_repo_path(tmp_path):
    # المسار الغائب بيترفض في طبقة الوصول قبل ما الـcollector يتعمل.
    with AccessPolicy.from_roots([str(tmp_path)], max_bytes=1024) as policy:
        with pytest.raises(AccessDenied):
            policy.open_dir(str(tmp_path / "does-not-exist"))


def test_git_collector_rejects_non_git_directory(tmp_path):
    plain_dir = tmp_path / "not_a_repo"
    plain_dir.mkdir()
    with AccessPolicy.from_roots([str(tmp_path)], max_bytes=1024) as policy:
        with pytest.raises(GitCollectorError):
            GitCollector(policy.open_dir(str(plain_dir)))


def test_git_collector_resolve_commit_and_branch(real_git_repo):
    policy = AccessPolicy.from_roots([str(real_git_repo.parent)], max_bytes=1024)
    collector = GitCollector(policy.open_dir(str(real_git_repo)))
    sha = collector.resolve_commit_sha()
    assert len(sha) == 40  # SHA-1 كامل حقيقي من git، مش placeholder
    branch = collector.resolve_branch()
    assert branch  # اسم فرع حقيقي (master أو main حسب إعداد git المحلي)


def _authorized(tmp_path, path):
    """بيفتح ملف عبر طبقة الوصول ويرجّع (policy, authorized) للتنظيف."""
    policy = AccessPolicy.from_roots([str(tmp_path)], max_bytes=1024 * 1024)
    return policy, policy.open_text(str(path))


def test_file_collector_reads_real_file(tmp_path):
    f = tmp_path / "traceback.txt"
    f.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")
    policy, authorized = _authorized(tmp_path, f)
    try:
        content = FileCollector.collect(authorized)
    finally:
        os.close(authorized.fd)
        policy._close()
    assert "KeyError" in content


def test_file_collector_rejects_missing_file(tmp_path):
    # الملف الغائب بيترفض في طبقة الوصول، مش في الـcollector: رسالة موحدة.
    with AccessPolicy.from_roots([str(tmp_path)], max_bytes=1024) as policy:
        with pytest.raises(AccessDenied):
            policy.open_text(str(tmp_path / "nope.txt"))


def test_file_collector_rejects_empty_file(tmp_path):
    f = tmp_path / "empty.txt"
    f.write_text("", encoding="utf-8")
    policy, authorized = _authorized(tmp_path, f)
    try:
        with pytest.raises(FileCollectorError):
            FileCollector.collect(authorized)
    finally:
        os.close(authorized.fd)
        policy._close()


# =============================================================================
# CLI end-to-end — على بيانات حقيقية بالكامل (git repo حقيقي + traceback حقيقي)
# =============================================================================


def test_cli_analyze_end_to_end_on_real_repo(real_git_repo, tmp_path, capsys):
    traceback_file = tmp_path / "real_traceback.txt"
    traceback_file.write_text("Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n", encoding="utf-8")

    parser = build_arg_parser()
    args = parser.parse_args([
        "analyze",
        "--repo", str(real_git_repo),
        "--allow-root", str(tmp_path),
        "--environment", "production",
        "--traceback", str(traceback_file),
    ])

    exit_code = run_analyze(args)
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Missing environment variable" in captured.out
    # Sprint 6: الـgit_diff مابقاش دليلًا مؤهلًا لـFT001، فالثقة 0.55 مش 0.90.
    # Wave 3: الثقة وزن قاعدة موسوم، مش نسبة مئوية.
    assert "Confidence (rule weight, not a probability): 0.55" in captured.out
    # Sprint 6: الـdiff بقى observation غير مؤهلة كدليل لـFT001، فقسم الـdiff
    # في التقرير مش بيتولد في السيناريو ده (سلوك مقصود، ADR-0014).
    assert "Application traceback" in captured.out
    assert "Git diff" not in captured.out
    assert "Deterministic guidance" in captured.out


def test_cli_analyze_fails_fast_with_no_sources(real_git_repo, capsys):
    parser = build_arg_parser()
    args = parser.parse_args([
        "analyze",
        "--repo", str(real_git_repo),
        "--environment", "production",
        "--no-diff",
    ])

    exit_code = run_analyze(args)
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "No incident data collected" in captured.err


def test_cli_analyze_reports_no_root_cause_for_unrelated_traceback(real_git_repo, tmp_path, capsys):
    traceback_file = tmp_path / "unrelated.txt"
    traceback_file.write_text("Some unrelated log line with no known pattern.\n", encoding="utf-8")

    parser = build_arg_parser()
    args = parser.parse_args([
        "analyze",
        "--repo", str(real_git_repo),
        "--allow-root", str(tmp_path),
        "--environment", "production",
        "--traceback", str(traceback_file),
        "--no-diff",
    ])

    exit_code = run_analyze(args)
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Outcome: abstained" in captured.out
    assert "NO_MATCHING_EVIDENCE" in captured.out
