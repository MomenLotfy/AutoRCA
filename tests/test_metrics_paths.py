"""Metrics wave 2: web, bundle, ci collect, k8s collect recording.

Contract (all paths): opt-in via AUTORCA_METRICS_DIR (absolute);
unset = off, no file, no behavior change. One whitelisted record per
analysis (bundle: one aggregate per invocation; ci/k8s record through
the CLI analyze they delegate to, exactly once). Recording failure
warns only and never masks the diagnosis, exit code, or HTTP result.
No raw evidence, paths, repo/service/pod names, or secrets in records.
Commands that never reach analysis record nothing.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import web_app
from cli.main import main as cli_main
from collectors import ci_collect, k8s_collect

REPO_ROOT = Path(__file__).resolve().parents[1]
INCIDENT = REPO_ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT001-10"
BUNDLES = REPO_ROOT / "evaluation" / "bundles"
POD = REPO_ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT011-03" / "pod.json"
RECORD_KEYS = {"ts", "duration_ms", "outcome", "failure_type_id",
               "source_kinds", "environment"}
SECRET = "planted-secret-value-123"


@pytest.fixture(autouse=True)
def _metrics_off_and_no_llm(monkeypatch):
    monkeypatch.delenv("AUTORCA_METRICS_DIR", raising=False)

    class _FailingClient:
        def __init__(self, **kwargs) -> None:
            pass

        def generate(self, request):
            raise web_app.LLMClientError("provider unavailable in tests")

    monkeypatch.setattr(web_app, "OpenAICompatibleLLMClient", _FailingClient)


def _records(directory: Path):
    path = directory / "metrics.jsonl"
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_text(encoding="utf-8")
    records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    for record in records:
        assert set(record) == RECORD_KEYS
        assert isinstance(record["duration_ms"], int)
        assert record["duration_ms"] >= 0
    return records, raw


# --------------------------------------------------------------------- web

def _web_payload():
    return {
        "environment": "production",
        "k8s_pod": str(INCIDENT / "pod.json"),
        "docker_log": str(INCIDENT / "previous.log"),
        "full_name": "demo/secret-repo-name",
    }


def _web_settings():
    return web_app.WebSettings(
        host="127.0.0.1", token="test-token-for-metrics",
        allowed_roots=(REPO_ROOT,))


def test_web_records_one_whitelisted_record(tmp_path, monkeypatch):
    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    result = web_app.analyze_incident(_web_payload(), _web_settings())
    assert result["deterministic"]["root_cause"] == \
        "missing_environment_variable"
    records, raw = _records(directory)
    assert len(records) == 1
    record = records[0]
    assert record["outcome"] == "diagnosed"
    assert record["failure_type_id"] == "FT001"
    # Engine source kinds, not API field names (docker_log).
    assert record["source_kinds"] == ["docker_output", "k8s_pod"]
    assert record["environment"] == "production"
    assert str(INCIDENT) not in raw
    assert "previous.log" not in raw
    assert "secret-repo-name" not in raw
    assert "test-token-for-metrics" not in raw


def test_web_off_by_default_no_file_same_result(tmp_path):
    result = web_app.analyze_incident(_web_payload(), _web_settings())
    assert result["deterministic"]["root_cause"] == \
        "missing_environment_variable"
    assert list(tmp_path.iterdir()) == []


def test_web_recording_failure_never_masks_diagnosis(tmp_path, monkeypatch,
                                                      caplog):
    monkeypatch.setenv("AUTORCA_METRICS_DIR", "relative/metrics")
    with caplog.at_level(logging.WARNING, logger="autorca.web"):
        result = web_app.analyze_incident(_web_payload(), _web_settings())
    assert result["deterministic"]["root_cause"] == \
        "missing_environment_variable"
    assert "metrics not recorded" in caplog.text
    assert not (tmp_path / "relative").exists()


def test_web_abstained_records_abstained(tmp_path, monkeypatch):
    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    settings = web_app.WebSettings(
        host="127.0.0.1", token="test-token-for-metrics",
        allowed_roots=(tmp_path,))
    result = web_app.analyze_incident(
        {"environment": "local"}, settings,
        uploads={"traceback": f"hello world {SECRET}\n"})
    assert result["deterministic"]["status"] == "abstained"
    records, raw = _records(directory)
    assert len(records) == 1
    assert records[0]["outcome"] == "abstained"
    assert records[0]["failure_type_id"] is None
    assert records[0]["source_kinds"] == ["traceback"]
    assert records[0]["environment"] == "local"
    assert SECRET not in raw


def test_web_invalid_environment_records_nothing(tmp_path, monkeypatch):
    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    settings = web_app.WebSettings(
        host="127.0.0.1", token="test-token-for-metrics",
        allowed_roots=(tmp_path,))
    with pytest.raises(web_app.AnalysisRequestError):
        web_app.analyze_incident(
            {"environment": "prod-secret-env"}, settings,
            uploads={"traceback": "hello\n"})
    assert not directory.exists()


# ------------------------------------------------------------------ bundle

def _bundle_args(tmp_path, name):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    if not (repo / ".git").exists():
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
    bundle_text = (BUNDLES / name / "bundle.json").read_text(encoding="utf-8")
    bundle_file = tmp_path / "bundle.json"
    bundle_file.write_text(bundle_text, encoding="utf-8")
    args = ["analyze", f"--repo={repo}", f"--allow-root={tmp_path}",
            "--no-diff", "--environment=production", "--format=json",
            f"--bundle={bundle_file}"]
    return args, json.loads(bundle_text)


def test_bundle_records_one_aggregate(tmp_path, monkeypatch, capsys):
    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    args, bundle = _bundle_args(tmp_path, "wave7d-positive")
    assert cli_main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["root_cause"] is not None
    records, raw = _records(directory)
    assert len(records) == 1  # aggregate, not one per service
    record = records[0]
    assert record["outcome"] == "diagnosed"
    assert record["failure_type_id"] == report["root_cause"]["failure_type"]
    expected_kinds = {"bundle"}
    for service in bundle["services"]:
        expected_kinds.update(service["sources"])
    assert set(record["source_kinds"]) == expected_kinds
    assert record["environment"] == "production"
    for service in bundle["services"]:
        assert service["name"] not in raw
    assert str(tmp_path) not in raw


def test_bundle_abstained_records_abstained(tmp_path, monkeypatch, capsys):
    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    args, _bundle = _bundle_args(tmp_path, "wave7d-coincidence")
    assert cli_main(args) == 2
    capsys.readouterr()
    records, _raw = _records(directory)
    assert len(records) == 1
    assert records[0]["outcome"] == "abstained"
    assert records[0]["failure_type_id"] is None
    assert "bundle" in records[0]["source_kinds"]


def test_bundle_off_and_failure_keep_exit_code(tmp_path, monkeypatch, capsys):
    args, _bundle = _bundle_args(tmp_path, "wave7d-positive")
    assert cli_main(args) == 0
    capsys.readouterr()
    assert not (tmp_path / "metrics").exists()

    monkeypatch.setenv("AUTORCA_METRICS_DIR", "relative/metrics")
    assert cli_main(args) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["root_cause"] is not None
    assert "metrics not recorded" in captured.err


# ---------------------------------------------------------------------- ci

def _fake_gh(conclusion="failure", log=None):
    log = log or (f"token={SECRET}\n"
                  "##[error]Input required and not supplied: key\n")

    def _gh(*args):
        if "--json" in args:
            return subprocess.CompletedProcess(
                args, 0,
                json.dumps({"status": "completed",
                            "conclusion": conclusion}), "")
        return subprocess.CompletedProcess(args, 0, log, "")
    return _gh


def test_ci_collect_records_exactly_once(tmp_path, monkeypatch):
    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    monkeypatch.setattr(ci_collect, "_gh", _fake_gh())
    out = tmp_path / "evidence"
    assert ci_collect.run(["1", "--repo", "owner/secret-repo",
                           "--out", str(out)]) == 0
    records, raw = _records(directory)
    assert len(records) == 1  # through CLI analyze, not double-counted
    assert records[0]["outcome"] == "diagnosed"
    assert re.fullmatch(r"FT\d{3}", records[0]["failure_type_id"])
    assert records[0]["source_kinds"] == ["ci_log"]
    assert records[0]["environment"] == "production"
    assert SECRET not in raw
    assert "secret-repo" not in raw
    assert str(out) not in raw


def test_ci_collect_off_failure_and_no_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr(ci_collect, "_gh", _fake_gh())
    out = tmp_path / "evidence"
    assert ci_collect.run(["1", "--repo", "o/r", "--out", str(out)]) == 0
    assert not (tmp_path / "metrics").exists()

    monkeypatch.setenv("AUTORCA_METRICS_DIR", "relative/metrics")
    assert ci_collect.run(["1", "--repo", "o/r", "--out", str(out)]) == 0

    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    monkeypatch.setattr(ci_collect, "_gh", _fake_gh(conclusion="success"))
    assert ci_collect.run(["1", "--repo", "o/r", "--out", str(out)]) == 2
    assert not directory.exists()  # successful run: no analysis, no record

    monkeypatch.setattr(
        ci_collect, "_gh",
        lambda *a: subprocess.CompletedProcess(a, 1, "", "run not found"))
    assert ci_collect.run(["999", "--repo", "o/r", "--out", str(out)]) == 1
    assert not directory.exists()  # collection failure: no record


# --------------------------------------------------------------------- k8s

def _fake_kubectl(tmp_path, monkeypatch, pod_text):
    (tmp_path / "pod").write_text(pod_text, encoding="utf-8")
    script = tmp_path / "kubectl"
    script.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"print(open({str(tmp_path / 'pod')!r}).read() "
        "if sys.argv[1] == 'get' else 'starting')\n",
        encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv(
        "PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")


def _k8s_run(tmp_path, monkeypatch):
    pod = json.loads(POD.read_text(encoding="utf-8"))
    pod["spec"]["containers"][0]["env"] = [
        {"name": "PASSWORD", "value": SECRET}]
    _fake_kubectl(tmp_path, monkeypatch, json.dumps(pod))
    return k8s_collect.run(
        ["oom", "--format", "json", "--out", str(tmp_path / "evidence")])


def test_k8s_collect_records_exactly_once(tmp_path, monkeypatch, capsys):
    directory = tmp_path / "metrics"
    monkeypatch.setenv("AUTORCA_METRICS_DIR", str(directory))
    assert _k8s_run(tmp_path, monkeypatch) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "diagnosed"
    records, raw = _records(directory)
    assert len(records) == 1  # through CLI analyze, not double-counted
    assert records[0]["outcome"] == "diagnosed"
    assert re.fullmatch(r"FT\d{3}", records[0]["failure_type_id"])
    assert "k8s_pod" in records[0]["source_kinds"]
    assert records[0]["environment"] == "production"
    assert SECRET not in raw
    assert "oom" not in raw
    assert str(tmp_path) not in raw


def test_k8s_collect_off_and_failure_keep_exit_code(tmp_path, monkeypatch,
                                                    capsys):
    assert _k8s_run(tmp_path, monkeypatch) == 0
    capsys.readouterr()
    assert not (tmp_path / "metrics").exists()

    monkeypatch.setenv("AUTORCA_METRICS_DIR", "relative/metrics")
    assert _k8s_run(tmp_path, monkeypatch) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["status"] == "diagnosed"
    assert "metrics not recorded" in captured.err
