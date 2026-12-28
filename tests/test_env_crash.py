"""The real crash is diagnosed; removing any one proof makes it abstain."""
import json
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT001-09"
POD = (CASE / "pod.json").read_text()
LOG = (CASE / "previous.log").read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-20260101-000000", sources=sources))


def exit_code(code):
    pod = json.loads(POD)
    item = pod["status"]["containerStatuses"][0]
    for state in (item["state"], item["lastState"]):
        if "terminated" in state:
            state["terminated"]["exitCode"] = code
    return json.dumps(pod)


def test_uncaught_env_keyerror_in_a_crashed_pod_is_diagnosed():
    result = run(k8s_pod=POD, traceback=LOG)
    assert result.status == "diagnosed"
    assert result.selected.failure_type_id == "FT001"


@pytest.mark.parametrize("sources", [
    {"traceback": LOG},
    {"k8s_pod": exit_code(2), "traceback": LOG},
    {"k8s_pod": POD, "traceback": LOG + "handled, continuing\n"},
    {"k8s_pod": POD, "traceback": LOG.replace("<frozen os>", "/app/settings.py")},
], ids=["no-pod", "other-exit-code", "not-last-line", "ordinary-dict"])
def test_any_missing_proof_abstains(sources):
    assert run(**sources).status == "abstained"
