"""Node/Java/Go missing-env fatal logs recorded on kind (lab/k8s_lang.sh).

Positives are the real recordings in the corpus. Negatives remove one proof
or use an ambiguous crash that must never diagnose FT001: no crashed pod, a
handled/default continuation, a mere mention, NullPointerException, Node
TypeError on undefined, Go panic on empty/nil, or the wrong exit code.
Wording-variant logs are synthetic mutations paired with a recorded pod.
"""
import json
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

CASES = Path(__file__).resolve().parents[1] / "evaluation" / "corpus" / "incidents"
ROOT = CASES.parents[2]
RECORDED = ["INC-FT001-10", "INC-FT001-11", "INC-FT001-12"]


def read(incident, name):
    return (CASES / incident / name).read_text()


def set_exit_code(pod, code):
    status = pod["status"]["containerStatuses"][0]
    for section in ("lastState", "state"):
        terminated = (status.get(section) or {}).get("terminated")
        if terminated:
            terminated["exitCode"] = code
            return pod
    raise AssertionError("recorded pod has no terminated state")


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-20260101-000000", sources=sources))


@pytest.mark.parametrize("incident", RECORDED)
def test_recorded_missing_env_crash_diagnoses(incident):
    result = run(k8s_pod=read(incident, "pod.json"),
                 docker_output=read(incident, "previous.log"))
    assert result.status == "diagnosed"
    assert result.selected.label == "missing_environment_variable"


@pytest.mark.parametrize("incident", RECORDED)
def test_missing_env_log_without_crashed_pod_abstains(incident):
    assert run(docker_output=read(incident, "previous.log")).status == "abstained"


@pytest.mark.parametrize("incident", RECORDED)
def test_handled_missing_env_abstains(incident):
    result = run(k8s_pod=read(incident, "pod.json"),
                 docker_output=read(incident, "previous.log")
                 + "using default value, continuing\n")
    assert result.status == "abstained"


AMBIGUOUS = [
    # Node: undefined config access, no env message.
    ("INC-FT001-10",
     "TypeError: Cannot read properties of undefined (reading 'url')\n"
     "    at Object.<anonymous> (/app/index.js:3:20)\n"
     "    at Module._compile (node:internal/modules/cjs/loader:1521:14)\n"
     "\nNode.js v22.24.0\n"),
    # Java: NPE, no env message.
    ("INC-FT001-11",
     'Exception in thread "main" java.lang.NullPointerException: '
     'Cannot invoke "String.length()" because "url" is null\n'
     "\tat Main.main(Main.java:1)\n"),
    # Java: IllegalState without an env message.
    ("INC-FT001-11",
     'Exception in thread "main" java.lang.IllegalStateException: '
     "database not initialized\n"
     "\tat Main.main(Main.java:1)\n"),
    # Go: panic on empty value, no env message (exit 2 pod below).
    ("INC-FT001-12",
     "panic: runtime error: index out of range [0] with length 0\n"
     "\ngoroutine 1 [running]:\nmain.main()\n\t/tmp/main.go:4 +0x45\n"),
    # Mere mentions.
    ("INC-FT001-10",
     "# Missing required environment variable: DATABASE_URL\nserver started\n"),
    ("INC-FT001-12",
     "INFO DATABASE_URL is not set, using default\nserver started\n"),
]


@pytest.mark.parametrize("incident,log", AMBIGUOUS,
                         ids=["node-typeerror", "java-npe", "java-illegal-state",
                              "go-panic-empty", "node-mention", "go-mention"])
def test_ambiguous_or_mentioned_env_abstains(incident, log):
    pod = json.loads(read(incident, "pod.json"))
    if "panic:" in log:  # Go panic proof uses exit 2; still must abstain.
        set_exit_code(pod, 2)
    result = run(k8s_pod=json.dumps(pod), docker_output=log)
    assert result.status == "abstained"


@pytest.mark.parametrize("incident", RECORDED)
def test_missing_env_wrong_exit_code_abstains(incident):
    pod = json.loads(read(incident, "pod.json"))
    set_exit_code(pod, 2)
    result = run(k8s_pod=json.dumps(pod),
                 docker_output=read(incident, "previous.log"))
    assert result.status == "abstained"


VARIANTS = [
    ("INC-FT001-10",
     "Error: Required environment variable API_TOKEN is not set\n"
     "    at Object.<anonymous> (/app/index.js:3:20)\n"
     "\nNode.js v22.24.0\n"),
    ("INC-FT001-11",
     'Exception in thread "main" java.lang.IllegalArgumentException: '
     "Missing environment variable: API_TOKEN\n"
     "\tat Main.main(Main.java:1)\n"),
    ("INC-FT001-12",
     "2026/12/30 04:00:00 environment variable API_TOKEN is required "
     "but not set\n"),
]


@pytest.mark.parametrize("incident,log", VARIANTS,
                         ids=["node-variant", "java-variant", "go-variant"])
def test_explicit_env_wording_variants_diagnose(incident, log):
    result = run(k8s_pod=read(incident, "pod.json"), docker_output=log)
    assert result.status == "diagnosed"
    assert result.selected.label == "missing_environment_variable"
