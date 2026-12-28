"""Real recordings; each negative removes one proof."""
import json
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

CASES = Path(__file__).resolve().parents[1] / "evaluation" / "corpus" / "incidents"
ROOT = CASES.parents[2]


def read(incident, name):
    return (CASES / incident / name).read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-20260101-000000", sources=sources))


def without_event(reason):
    events = json.loads(read("INC-FT007-02", "events.json"))
    events["items"] = [e for e in events["items"] if e["reason"] != reason]
    return json.dumps(events)


@pytest.mark.parametrize("sources", [
    {"k8s_events": without_event("Unhealthy")},
    {"k8s_events": without_event("Killing")},
    {"traceback": read("INC-FT009-02", "previous.log")},
    {"traceback": read("INC-FT010-02", "previous.log")},
    {"traceback": read("INC-FT010-02", "previous.log") + "handled, continuing\n",
     "k8s_pod": read("INC-FT010-02", "pod.json")},
], ids=["no-unhealthy", "no-killing", "refused-no-pod", "denied-no-pod", "denied-handled"])
def test_any_missing_proof_abstains(sources):
    assert run(**sources).status == "abstained"
