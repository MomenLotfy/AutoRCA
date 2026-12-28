"""JSON report, exit codes and the shared CI runner, on real recordings."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CASES = "evaluation/corpus/incidents"


def runner(tmp_path, **extra):
    env = {"PATH": "/usr/bin:/bin", "AUTORCA_REPO": str(ROOT), "AUTORCA_DIFF": "false",
           "AUTORCA_REPORT": str(tmp_path / "r.json"), "GITHUB_OUTPUT": str(tmp_path / "out"),
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"), **extra}
    return subprocess.run([sys.executable, str(ROOT / "integrations" / "run_ci.py")],
                          env=env, capture_output=True, text=True, timeout=60)


def test_diagnosis_is_reported_and_deterministic(tmp_path):
    reports = []
    for _ in range(2):
        done = runner(tmp_path, AUTORCA_K8S_POD=f"{CASES}/INC-FT011-03/pod.json")
        assert done.returncode == 0, done.stderr
        reports.append((tmp_path / "r.json").read_bytes())
    assert reports[0] == reports[1]
    report = json.loads(reports[0])
    assert report["status"] == "diagnosed"
    assert report["root_cause"]["severity"] == "high"
    assert report["evidence"][0]["source"] == "k8s_pod"
    assert "status=diagnosed" in (tmp_path / "out").read_text()
    assert "container_memory_limit_oom" in (tmp_path / "summary").read_text()


@pytest.mark.parametrize("flag,code", [("false", 0), ("true", 2)])
def test_abstention_fails_the_job_only_on_request(tmp_path, flag, code):
    done = runner(tmp_path, AUTORCA_K8S_POD=f"{CASES}/INC-FT011-04/pod.json",
                  AUTORCA_FAIL_ON_ABSTAIN=flag)
    assert done.returncode == code, done.stderr
    assert json.loads((tmp_path / "r.json").read_text())["root_cause"] is None


def test_missing_file_fails_without_a_report(tmp_path):
    done = runner(tmp_path, AUTORCA_K8S_POD="no-such.json")
    assert done.returncode == 1
    assert not (tmp_path / "r.json").exists()


def test_usage_error_is_not_confused_with_abstention():
    done = subprocess.run([sys.executable, "-m", "cli.main", "analyze", "--nope"],
                          cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 64
