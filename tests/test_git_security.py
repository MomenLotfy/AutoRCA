"""
tests/test_git_security.py
-----------------------------------------------------------------------------
اختبارات 5D — GitCollector على دليل مفوّض:

  * مستودع عادي جوه جذر مسموح → شغال.
  * git dir برّه الجذور (worktree، أو gitfile بيشاور لبرّه) → رفض.
  * worktree شرعي معلن في `AUTORCA_GIT_DIRS` → مسموح.
  * `.git` كـsymlink → رفض.
  * ميتاداتا تالفة أو git dir غائب → رفض.
  * `objects/info/alternates` → رفض.
  * `GIT_DIR` موروث ما بيأثرش (البيئة بتتبني من الصفر).
  * bare repo مدعومة بقاعدة واضحة (HEAD + objects، ومفيش toplevel).
  * cwd مثبّت على الـfd على لينكس، والتحقق بعد التشغيل من هوية المستودع.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from access import AccessPolicy
from collectors.git_collector import GitCollector, GitCollectorError

MAX_BYTES = 8 * 1024 * 1024


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q")
    _git(path, "config", "user.email", "test@local")
    _git(path, "config", "user.name", "Test")
    (path / "app.py").write_text("PORT = 8000\n", encoding="utf-8")
    _git(path, "add", "-A")
    _git(path, "commit", "-q", "-m", "Initial")
    (path / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
    _git(path, "add", "-A")
    _git(path, "commit", "-q", "-m", "Remove PORT")
    return path


def _collector(path, *, roots=None, env=None) -> GitCollector:
    root_list = roots or [str(Path(path).parent)]
    policy = AccessPolicy.from_roots(root_list, max_bytes=MAX_BYTES)
    return GitCollector(policy.open_dir(str(path)), env=env)


def _base_env(**extra: str) -> dict:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **extra}


# =============================================================================
# المسار السليم
# =============================================================================
def test_normal_repository_inside_an_allowed_root_works(repo):
    collector = _collector(repo)
    assert collector.repo_path == str(repo)
    assert "-PORT = 8000" in collector.collect_diff()
    assert len(collector.resolve_commit_sha()) == 40


def test_collector_requires_an_authorized_dir():
    with pytest.raises(TypeError):
        GitCollector("/tmp")


def test_git_runs_with_the_fd_pinned_as_working_directory(repo, monkeypatch):
    seen = []
    real_popen = subprocess.Popen

    def spy(command, *args, **kwargs):
        seen.append(kwargs.get("cwd"))
        return real_popen(command, *args, **kwargs)

    # من Sprint 8: collector بينفّذ git بـPopen (مجموعة عملية مستقلة)،
    # لكن الـcwd لسه fd المستودع — وده اللي بيتأكد هنا.
    monkeypatch.setattr("collectors.git_collector.subprocess.Popen", spy)
    _collector(repo).collect_diff()

    assert seen, "git ما اشتغلش أصلًا"
    if os.path.isdir("/proc/self/fd"):
        assert all(cwd and cwd.startswith("/proc/self/fd/") for cwd in seen)


# =============================================================================
# git dir برّه الجذور: worktrees
# =============================================================================
def test_worktree_with_a_git_dir_outside_the_root_is_refused(tmp_path, repo):
    worktree = tmp_path / "worktree"
    _git(repo, "worktree", "add", "-q", str(worktree), "-b", "side")

    with pytest.raises(GitCollectorError) as error:
        _collector(worktree, roots=[str(worktree)])
    assert "worktree" in str(error.value).lower()
    assert str(tmp_path) not in str(error.value)


def test_worktree_is_allowed_when_its_git_dir_is_listed(tmp_path, repo):
    worktree = tmp_path / "worktree"
    _git(repo, "worktree", "add", "-q", str(worktree), "-b", "side")

    collector = _collector(
        worktree,
        roots=[str(worktree)],
        env=_base_env(AUTORCA_GIT_DIRS=str(repo / ".git")),
    )
    assert "-PORT = 8000" in collector.collect_diff()


def test_relative_git_dirs_entry_is_refused(tmp_path, repo):
    worktree = tmp_path / "worktree"
    _git(repo, "worktree", "add", "-q", str(worktree), "-b", "side")

    with pytest.raises(GitCollectorError):
        _collector(worktree, roots=[str(worktree)], env=_base_env(AUTORCA_GIT_DIRS="relative/path"))


def test_missing_git_dirs_entry_is_refused(tmp_path, repo):
    worktree = tmp_path / "worktree"
    _git(repo, "worktree", "add", "-q", str(worktree), "-b", "side")

    with pytest.raises(GitCollectorError):
        _collector(
            worktree,
            roots=[str(worktree)],
            env=_base_env(AUTORCA_GIT_DIRS=str(tmp_path / "absent")),
        )


# =============================================================================
# ميتاداتا: symlink، gitfile تالف، git dir غائب
# =============================================================================
def test_dot_git_symlink_is_refused(tmp_path, repo):
    linked = tmp_path / "linked_repo"
    linked.mkdir()
    (linked / "app.py").write_text("x\n", encoding="utf-8")
    os.symlink(repo / ".git", linked / ".git")

    with pytest.raises(GitCollectorError):
        _collector(linked)


def test_gitfile_with_garbage_is_refused(tmp_path, repo):
    broken = tmp_path / "broken_repo"
    broken.mkdir()
    (broken / "app.py").write_text("x\n", encoding="utf-8")
    (broken / ".git").write_text("this is not a gitdir line\n", encoding="utf-8")

    with pytest.raises(GitCollectorError):
        _collector(broken)


def test_gitfile_pointing_to_a_missing_directory_is_refused(tmp_path, repo):
    broken = tmp_path / "broken_repo"
    broken.mkdir()
    (broken / "app.py").write_text("x\n", encoding="utf-8")
    (broken / ".git").write_text(f"gitdir: {tmp_path / 'absent' / '.git'}\n", encoding="utf-8")

    with pytest.raises(GitCollectorError):
        _collector(broken)


def test_directory_without_git_metadata_is_refused(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "app.py").write_text("x\n", encoding="utf-8")

    with pytest.raises(GitCollectorError):
        _collector(plain)


def test_empty_gitfile_is_refused(tmp_path, repo):
    broken = tmp_path / "empty_gitfile"
    broken.mkdir()
    (broken / ".git").write_text("", encoding="utf-8")

    with pytest.raises(GitCollectorError):
        _collector(broken)


# =============================================================================
# alternates
# =============================================================================
def test_non_empty_alternates_is_refused(repo, tmp_path):
    info = repo / ".git" / "objects" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "alternates").write_text(f"{tmp_path / 'other-objects'}\n", encoding="utf-8")

    with pytest.raises(GitCollectorError) as error:
        _collector(repo)
    assert "alternates" in str(error.value).lower()


def test_empty_alternates_file_is_allowed(repo):
    info = repo / ".git" / "objects" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "alternates").write_text("\n", encoding="utf-8")

    assert "-PORT = 8000" in _collector(repo).collect_diff()


# =============================================================================
# البيئة: GIT_DIR الموروث ما بيأثرش
# =============================================================================
def test_inherited_git_dir_does_not_change_the_repository(tmp_path, repo, monkeypatch):
    other = tmp_path / "other_repo"
    other.mkdir()
    _git(other, "init", "-q")
    _git(other, "config", "user.email", "test@local")
    _git(other, "config", "user.name", "Test")
    (other / "other.py").write_text("OTHER = 1\n", encoding="utf-8")
    _git(other, "add", "-A")
    _git(other, "commit", "-q", "-m", "Other initial")
    (other / "other.py").write_text("OTHER = 2\n", encoding="utf-8")
    _git(other, "add", "-A")
    _git(other, "commit", "-q", "-m", "Other change")

    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other))
    monkeypatch.setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", str(other / ".git" / "objects"))

    diff = _collector(repo).collect_diff()
    assert "app.py" in diff
    assert "other.py" not in diff


def test_environment_is_built_from_scratch(repo):
    collector = _collector(repo)
    env = collector._env
    assert "GIT_DIR" not in env
    assert "GIT_WORK_TREE" not in env
    assert "GIT_ALTERNATE_OBJECT_DIRECTORIES" not in env
    assert "GIT_EXTERNAL_DIFF" not in env
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["LANG"] == "C"
    assert env["HOME"] != os.environ.get("HOME")


def test_repository_config_hooks_do_not_run(repo, tmp_path):
    """hooks path مقفول: أي hook متعرّف في المستودع ما بيتنفّذش."""
    marker = tmp_path / "hook-ran.marker"
    hooks = repo / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    hook = hooks / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    os.chmod(hook, 0o755)

    _collector(repo).collect_diff()
    assert not marker.exists()


# =============================================================================
# bare repo
# =============================================================================
def test_bare_repository_is_supported(tmp_path, repo):
    bare = tmp_path / "bare.git"
    subprocess.run(
        ["git", "clone", "--bare", "-q", str(repo), str(bare)],
        capture_output=True,
        text=True,
        check=True,
    )

    collector = _collector(bare)
    assert "-PORT = 8000" in collector.collect_diff()


# =============================================================================
# تبديل git dir بعد البناء (TOCTOU)
# =============================================================================
def test_swapping_the_git_dir_after_construction_is_refused(tmp_path, repo):
    """
    الثغرة اللي أبلغ عنها المراجع: بعد بناء الـcollector، بدّل `.git` بملف
    gitfile بيشاور على مستودع برّه الجذر. قبل الإصلاح كان collect_diff
    بيرجّع diff المستودع الخارجي؛ بعد تثبيت الـfd بيترفض.
    """
    outside = tmp_path / "outside_repo"
    outside.mkdir()
    _git(outside, "init", "-q")
    _git(outside, "config", "user.email", "test@local")
    _git(outside, "config", "user.name", "Test")
    (outside / "outside.py").write_text("OUTSIDE = 1\n", encoding="utf-8")
    _git(outside, "add", "-A")
    _git(outside, "commit", "-q", "-m", "Outside one")
    (outside / "outside.py").write_text("OUTSIDE = 2\n", encoding="utf-8")
    _git(outside, "add", "-A")
    _git(outside, "commit", "-q", "-m", "Outside two")

    collector = _collector(repo)

    real_git = repo / ".git"
    real_git.rename(repo / ".git.original")
    (repo / ".git").write_text(f"gitdir: {outside / '.git'}\n", encoding="utf-8")

    with pytest.raises(GitCollectorError) as error:
        collector.collect_diff()
    message = str(error.value)
    assert "outside.py" not in message
    assert str(tmp_path) not in message


def test_replacing_the_git_dir_with_another_repository_is_refused(tmp_path, repo):
    collector = _collector(repo)

    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q")
    _git(other, "config", "user.email", "test@local")
    _git(other, "config", "user.name", "Test")
    (other / "x.py").write_text("X = 1\n", encoding="utf-8")
    _git(other, "add", "-A")
    _git(other, "commit", "-q", "-m", "one")
    (other / "x.py").write_text("X = 2\n", encoding="utf-8")
    _git(other, "add", "-A")
    _git(other, "commit", "-q", "-m", "two")

    (repo / ".git").rename(repo / ".git.moved")
    os.replace(other / ".git", repo / ".git")

    with pytest.raises(GitCollectorError):
        collector.collect_diff()
