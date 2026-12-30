"""Node/Java/Go fatal logs recorded on kind (lab/k8s_lang.sh).

Positives are the real recordings in the corpus. Each negative removes one
proof: no crashed pod, a log line after the fatal block (handled error), a
mere mention, Java FileNotFoundException without "(Permission denied)", or
the wrong exit code for the runtime.
"""
import json
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

CASES = Path(__file__).resolve().parents[1] / "evaluation" / "corpus" / "incidents"
ROOT = CASES.parents[2]

RECORDED = [
    ("INC-FT002-07", "missing_dependency"),
    ("INC-FT002-08", "missing_dependency"),
    ("INC-FT003-06", "port_conflict"),
    ("INC-FT003-07", "port_conflict"),
    ("INC-FT003-08", "port_conflict"),
    ("INC-FT009-03", "dependency_unreachable"),
    ("INC-FT009-04", "dependency_unreachable"),
    ("INC-FT009-05", "dependency_unreachable"),
    ("INC-FT010-03", "permission_denied"),
    ("INC-FT010-04", "permission_denied"),
    ("INC-FT010-05", "permission_denied"),
]


def read(incident, name):
    return (CASES / incident / name).read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-20260101-000000", sources=sources))


@pytest.mark.parametrize("incident,label", RECORDED, ids=[c[0] for c in RECORDED])
def test_recorded_language_crash_diagnoses(incident, label):
    result = run(k8s_pod=read(incident, "pod.json"),
                 docker_output=read(incident, "previous.log"))
    assert result.status == "diagnosed"
    assert result.selected.label == label


@pytest.mark.parametrize("incident,_label", RECORDED, ids=[c[0] for c in RECORDED])
def test_language_log_without_crashed_pod_abstains(incident, _label):
    # Node port conflict keeps its pre-existing log-only standard (FT003).
    if incident == "INC-FT003-08":
        pytest.skip("node EADDRINUSE already diagnosed from the log alone")
    assert run(docker_output=read(incident, "previous.log")).status == "abstained"


@pytest.mark.parametrize("incident,_label", RECORDED, ids=[c[0] for c in RECORDED])
def test_handled_language_error_abstains(incident, _label):
    if incident == "INC-FT003-08":
        pytest.skip("node EADDRINUSE already diagnosed from the log alone")
    result = run(k8s_pod=read(incident, "pod.json"),
                 docker_output=read(incident, "previous.log") + "handled, continuing\n")
    assert result.status == "abstained"


def test_java_file_not_found_without_permission_denied_abstains():
    log = read("INC-FT010-04", "previous.log").replace(
        "(Permission denied)", "(No such file or directory)")
    result = run(k8s_pod=read("INC-FT010-04", "pod.json"), docker_output=log)
    assert result.status == "abstained"


@pytest.mark.parametrize("log", [
    "# Error: connect ECONNREFUSED 127.0.0.1:5432\nserver started\n",
    "INFO retrying after java.net.ConnectException: Connection refused\nserver started\n",
    "docs: panic: open /etc/autorca: permission denied means check ownership\n",
], ids=["node-comment", "java-mention", "go-mention"])
def test_error_string_merely_mentioned_abstains(log):
    result = run(k8s_pod=read("INC-FT009-03", "pod.json"), docker_output=log)
    assert result.status == "abstained"


def test_go_panic_with_wrong_exit_code_abstains():
    pod = json.loads(read("INC-FT010-05", "pod.json"))
    pod["status"]["containerStatuses"][0]["lastState"]["terminated"]["exitCode"] = 1
    result = run(k8s_pod=json.dumps(pod),
                 docker_output=read("INC-FT010-05", "previous.log"))
    assert result.status == "abstained"


def test_node_crash_with_go_panic_exit_code_abstains():
    pod = json.loads(read("INC-FT009-03", "pod.json"))
    pod["status"]["containerStatuses"][0]["lastState"]["terminated"]["exitCode"] = 2
    result = run(k8s_pod=json.dumps(pod),
                 docker_output=read("INC-FT009-03", "previous.log"))
    assert result.status == "abstained"
