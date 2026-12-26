"""
tests/test_git_collector_hardening.py
-----------------------------------------------------------------------------
تقويتين في GitCollector.collect_diff:

1) مسار الـ default (git diff HEAD~1 HEAD) بقى بياخد --no-ext-diff
   و--no-textconv زي مسار الـ commit، فأي external diff driver أو textconv
   متعرّف في إعدادات المستودع ما بيتنفّذش في الحالتين.
2) أي قيمة غير None بتمر على validate_commit_ref، فـ "" والمسافات
   بقوا GitRefValidationError بدل ما يسقطوا على مسار الـ default.
   مفيش str() تحويل قبل التحقق.

الاختبارات السلوكية بتعرّف external driver وtextconv حقيقيين في مستودع
مؤقت، وبتثبت إنهم بيتنفّذوا من غير العلم وبيتوقفوا معاه.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from access import AccessPolicy
from collectors import git_collector
from collectors.git_collector import GitCollector, GitCollectorError, GitRefValidationError


def _git(repo_path: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(repo_path), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout


def _collector(path, *, env=None) -> GitCollector:
    """GitCollector على دليل مفوّض من طبقة الوصول (عقد 5D)."""
    policy = AccessPolicy.from_roots([str(Path(path).parent)], max_bytes=8 * 1024 * 1024)
    return GitCollector(policy.open_dir(str(path)), env=env)


@pytest.fixture()
def real_git_repo(tmp_path) -> Path:
    repo = tmp_path / "incident_repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@local")
    _git(repo, "config", "user.name", "Test")
    env_file = repo / ".env"
    env_file.write_text("DEBUG=true\nPORT=8000\nSECRET_KEY=xyz\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Initial working deployment")
    env_file.write_text("DEBUG=true\nSECRET_KEY=xyz\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Remove PORT by mistake")
    return repo


@pytest.fixture()
def captured_argv(monkeypatch):
    """
    بيلتقط argv بتاع كل عملية git من غير ما يغيّر النتيجة. من Sprint 8 الـ
    collector بيستخدم Popen (عشان يقدر يقتل مجموعة العملية عند الـtimeout)،
    فالالتقاط على نفس المسار اللي بينفّذ فعلًا.
    """
    calls: list = []
    real_popen = subprocess.Popen

    def spy(args, *rest, **kwargs):
        calls.append(list(args) if isinstance(args, (list, tuple)) else args)
        return real_popen(args, *rest, **kwargs)

    monkeypatch.setattr(git_collector.subprocess, "Popen", spy)
    return calls


# =============================================================================
# 1) العلمين في المسارين
# =============================================================================


def test_default_diff_uses_no_ext_diff_and_no_textconv(real_git_repo, captured_argv):
    collector = _collector(real_git_repo)
    # الباني نفسه بيشغّل rev-parse للتحقق من هوية المستودع؛ بنقيس أمر الـdiff لوحده.
    captured_argv.clear()

    collector.collect_diff()

    assert len(captured_argv) == 1
    argv = captured_argv[0]
    assert argv[0] == "git"
    # من 5D: مفيش -C — الـcwd مثبّت على fd المستودع، والإعدادات مقفولة.
    assert "-C" not in argv
    assert argv[1:5] == ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]
    assert argv[5] == "diff"
    assert "--no-ext-diff" in argv
    assert "--no-textconv" in argv
    assert argv[-2:] == ["HEAD~1", "HEAD"]


def test_commit_diff_still_uses_no_ext_diff_and_no_textconv(real_git_repo, captured_argv):
    collector = _collector(real_git_repo)
    sha = collector.resolve_commit_sha("HEAD")
    captured_argv.clear()

    collector.collect_diff(commit=sha)

    argv = captured_argv[0]
    assert "show" in argv
    assert "--no-ext-diff" in argv
    assert "--no-textconv" in argv
    assert argv[-1] == "--"


def test_default_diff_ignores_an_external_diff_driver(real_git_repo, tmp_path):
    marker = tmp_path / "external-driver-ran.marker"
    _git(real_git_repo, "config", "diff.evil.command", f"touch {marker}")
    (real_git_repo / ".gitattributes").write_text("*.env diff=evil\n", encoding="utf-8")

    # السيطرة: نفس الأمر من غير العلم بينفّذ الـ driver فعلًا.
    _git(real_git_repo, "diff", "HEAD~1", "HEAD")
    assert marker.exists(), "الـ driver مكانش هيتنفّذ أصلًا، فالاختبار مش بيثبت حاجة"

    marker.unlink()
    diff = _collector(real_git_repo).collect_diff()

    assert "-PORT=8000" in diff
    assert not marker.exists(), "external diff driver اتنفّذ رغم --no-ext-diff"


def test_default_diff_ignores_textconv(real_git_repo, tmp_path):
    marker = tmp_path / "textconv-ran.marker"
    _git(real_git_repo, "config", "diff.evilconv.textconv", f"touch {marker}")
    (real_git_repo / ".gitattributes").write_text("*.env diff=evilconv\n", encoding="utf-8")

    _git(real_git_repo, "diff", "HEAD~1", "HEAD")
    assert marker.exists(), "textconv مكانش هيتنفّذ أصلًا، فالاختبار مش بيثبت حاجة"

    marker.unlink()
    _collector(real_git_repo).collect_diff()

    assert not marker.exists(), "textconv اتنفّذ رغم --no-textconv"


# =============================================================================
# 2) القيم الفاضية والأنواع غير النصية
# =============================================================================


@pytest.mark.parametrize("value", ["", " ", "   ", "\t", "\n", " \t\n "])
def test_empty_or_whitespace_commit_is_rejected(real_git_repo, value, captured_argv):
    collector = _collector(real_git_repo)
    captured_argv.clear()

    with pytest.raises(GitRefValidationError):
        collector.collect_diff(commit=value)

    assert captured_argv == [], "قيمة فاضية ما ينفعش توصل لـ git أصلًا"


@pytest.mark.parametrize("value", [123, 0, True, False, 1.5, [], ["HEAD"], {}, {"a": 1}])
def test_non_string_commit_is_rejected(real_git_repo, value, captured_argv):
    collector = _collector(real_git_repo)
    captured_argv.clear()

    with pytest.raises(GitRefValidationError):
        collector.collect_diff(commit=value)

    assert captured_argv == [], f"قيمة من نوع {type(value).__name__} وصلت لـ git"


def test_none_still_uses_the_default_diff(real_git_repo):
    diff = _collector(real_git_repo).collect_diff(commit=None)
    assert "-PORT=8000" in diff


def test_valid_commit_still_works(real_git_repo):
    collector = _collector(real_git_repo)
    sha = collector.resolve_commit_sha("HEAD")
    diff = collector.collect_diff(commit=sha)
    assert "-PORT=8000" in diff
    assert "diff --git" in diff


def test_valid_ref_forms_still_work(real_git_repo):
    collector = _collector(real_git_repo)
    for ref in ("HEAD", "HEAD~1", collector.resolve_branch()):
        assert "diff --git" in collector.collect_diff(commit=ref)


def test_unknown_commit_is_still_a_plain_collector_error(real_git_repo):
    collector = _collector(real_git_repo)
    with pytest.raises(GitCollectorError) as error:
        collector.collect_diff(commit="0" * 40)
    assert not isinstance(error.value, GitRefValidationError)
