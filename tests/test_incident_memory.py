"""Incident memory: opt-in, deterministic match, no secret leakage."""
from __future__ import annotations

import json
import os
import stat
from types import SimpleNamespace

import pytest

from integrations.pr_comment import build_comment
from reporting.incident_memory import (
    MEMORY_FILENAME,
    MemoryError,
    MemoryStore,
    build_record,
    fingerprint_from_result,
    record_and_match,
    remember_resolution,
    seen_before,
)


def _result(ft="FT001", status="diagnosed", data=None):
    obs = SimpleNamespace(id="obs-1", data=data or {"variable": "DATABASE_URL"})
    selected = SimpleNamespace(
        failure_type_id=ft,
        links=[SimpleNamespace(relation="supports", evidence_id="ev-1")],
    ) if status == "diagnosed" else None
    return SimpleNamespace(
        decision=SimpleNamespace(status=status),
        selected=selected,
        evidence_list=[{"id": "ev-1", "observation_id": "obs-1"}],
        observations=[obs],
    )


def _env(tmp_path):
    return {"AUTORCA_MEMORY_DIR": str(tmp_path / "memory")}


def _record(tmp_path, result=None, resolution=None):
    return record_and_match(
        result or _result(), source_kinds=["docker_output"],
        environment="production", resolution=resolution, env=_env(tmp_path))


def test_first_time_no_claim_second_time_seen_before(tmp_path):
    assert _record(tmp_path, resolution="restored DATABASE_URL from vault") is None
    summary = _record(tmp_path)
    assert summary["count"] == 1
    assert summary["matched_evidence_names"] == ["DATABASE_URL"]
    assert summary["last_resolution"] == "restored DATABASE_URL from vault"
    assert _record(tmp_path)["count"] == 2


def test_no_match_different_name_or_failure_type(tmp_path):
    _record(tmp_path)
    other_name = _result(data={"key": "REDIS_URL"})
    assert _record(tmp_path, other_name) is None
    other_ft = _result(ft="FT008")
    assert _record(tmp_path, other_ft) is None


def test_abstention_records_nothing_and_claims_nothing(tmp_path):
    _record(tmp_path)
    assert _record(tmp_path, _result(status="abstained")) is None
    store = MemoryStore(tmp_path / "memory")
    assert len(store.list_records()) == 1


def test_memory_off_is_a_noop(tmp_path):
    assert record_and_match(
        _result(), source_kinds=["docker_output"],
        environment="production", env={}) is None
    assert not (tmp_path / "memory").exists()
    with pytest.raises(MemoryError):
        remember_resolution("fixed it", env={})


def test_remember_attaches_to_most_recent(tmp_path):
    _record(tmp_path)
    _record(tmp_path, _result(ft="FT008", data={"key": "DEPLOY_TOKEN"}))
    record = remember_resolution(
        "added the missing secret in CI settings",
        failure_type_id="FT001", env=_env(tmp_path))
    assert record["failure_type_id"] == "FT001"
    summary = _record(tmp_path)
    assert summary["last_resolution"] == "added the missing secret in CI settings"
    with pytest.raises(MemoryError):
        remember_resolution("   ", env=_env(tmp_path))


def test_corrupt_lines_are_skipped(tmp_path):
    _record(tmp_path, resolution="first fix")
    path = tmp_path / "memory" / MEMORY_FILENAME
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("not json at all\n")
        handle.write(json.dumps({"failure_type_id": "FT001"}) + "\n")
    assert _record(tmp_path)["count"] == 1


def test_no_secret_leakage(tmp_path):
    # A NAME=value pair or a sentence can never become an evidence name.
    result = _result(data={
        "key": "DATABASE_URL=postgres://user:hunter2@db.internal/app",
        "name": "the password is hunter2",
        "module": "requests",
    })
    fingerprint = fingerprint_from_result(
        result, source_kinds=["docker_output"], environment="production")
    assert fingerprint["evidence_names"] == ["requests"]
    _record(tmp_path, result, resolution="rotated password=hunter2secretvalue")
    raw = (tmp_path / "memory" / MEMORY_FILENAME).read_text(encoding="utf-8")
    assert "hunter2" not in raw
    assert "db.internal" not in raw


def test_storage_permissions(tmp_path):
    _record(tmp_path)
    directory = tmp_path / "memory"
    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(directory / MEMORY_FILENAME).st_mode) == 0o600
    os.chmod(directory, 0o755)
    with pytest.raises(MemoryError):
        MemoryStore(directory).list_records()


def test_seen_before_requires_overlapping_names():
    fingerprint = {"failure_type_id": "FT001", "evidence_names": []}
    record = build_record(
        {"failure_type_id": "FT001", "source_kinds": ["docker_output"],
         "environment": "production", "evidence_names": []})
    assert seen_before([record], fingerprint) is None


def test_pr_comment_shows_seen_before_only_when_diagnosed():
    report = {
        "status": "diagnosed",
        "root_cause": {"label": "missing_env", "failure_type_id": "FT001",
                       "severity": "high", "confidence": 0.55,
                       "suggested_fix": "restore it"},
        "incident_memory": {"count": 2, "last_seen": "2027-01-01T00:00:00+00:00",
                            "matched_evidence_names": ["DATABASE_URL"],
                            "last_resolution": "restored from vault"},
        "evidence": [],
    }
    comment = build_comment(report)
    assert "Seen before:** 2 time(s)" in comment
    assert "restored from vault" in comment
    abstained = dict(report, status="abstained", root_cause=None,
                     reason_code="INSUFFICIENT_EVIDENCE", next_steps=[])
    assert "Seen before" not in build_comment(abstained)


def test_cli_parser_has_remember_and_resolution():
    from cli.main import build_arg_parser
    parser = build_arg_parser()
    args = parser.parse_args(
        ["remember", "--resolution", "fixed", "--failure-type", "FT001"])
    assert args.command == "remember" and args.resolution == "fixed"
    args = parser.parse_args(
        ["analyze", "--repo", ".", "--environment", "local",
         "--resolution", "fixed"])
    assert args.resolution == "fixed"
