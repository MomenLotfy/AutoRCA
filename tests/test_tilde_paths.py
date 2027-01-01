"""Tilde expansion in web paths: ~/... works, escapes still denied."""
from __future__ import annotations

import subprocess

import pytest

import web_app
from access.errors import AccessDenied


def _settings(root):
    return web_app.WebSettings(
        host="127.0.0.1", token="test-token", allowed_roots=(root,)
    )


def test_expand_user_path_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert web_app.expand_user_path("~/Desktop/AutoRCA") == str(
        tmp_path / "Desktop" / "AutoRCA"
    )
    assert web_app.expand_user_path("~") == str(tmp_path)
    assert web_app.expand_user_path("/abs/path") == "/abs/path"
    assert web_app.expand_user_path("relative/path") == "relative/path"
    # Unknown user is left unchanged and will be denied downstream.
    assert web_app.expand_user_path("~no-such-user-xyz/x") == "~no-such-user-xyz/x"


def test_tilde_evidence_and_repo_paths_accepted(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    repo = tmp_path / "Desktop" / "AutoRCA"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "previous.log").write_text(
        "Error: Missing required environment variable: DATABASE_URL\n",
        encoding="utf-8",
    )
    result = web_app.analyze_incident(
        {
            "repo": "~/Desktop/AutoRCA",
            "environment": "local",
            "no_diff": True,
            "docker_log": "~/Desktop/AutoRCA/previous.log",
        },
        _settings(tmp_path),
    )
    assert result["deterministic"]["status"] in {"diagnosed", "abstained"}


def test_tilde_outside_allowed_roots_denied(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (tmp_path / "outside.log").write_text("secret-ish\n", encoding="utf-8")
    with pytest.raises(AccessDenied) as exc:
        web_app.analyze_incident(
            {"environment": "local", "docker_log": "~/outside.log"},
            _settings(allowed),
        )
    assert "allowed roots" in str(exc.value)


def test_tilde_traversal_denied(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (tmp_path / "outside.log").write_text("x\n", encoding="utf-8")
    with pytest.raises(AccessDenied):
        web_app.analyze_incident(
            {"environment": "local", "docker_log": "~/allowed/../outside.log"},
            _settings(allowed),
        )


def test_symlink_escape_still_denied(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside.log"
    outside.write_text("x\n", encoding="utf-8")
    (allowed / "link.log").symlink_to(outside)
    with pytest.raises(AccessDenied):
        web_app.analyze_incident(
            {"environment": "local", "docker_log": "~/allowed/link.log"},
            _settings(allowed),
        )
