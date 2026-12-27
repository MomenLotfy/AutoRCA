"""Built on real kind recordings; negative cases are edits of those recordings."""
import json
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "evaluation" / "corpus" / "incidents"
OOM = (CASES / "INC-FT011-03" / "pod.json").read_text()
EXIT137 = (CASES / "INC-FT011-04" / "pod.json").read_text()
LOG = (ROOT / "tests" / "fixtures" / "k8s_missing_env_previous.log").read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-K8S-TEST", sources=sources))


def edited(change):
    pod = json.loads(OOM)
    change(pod)
    return json.dumps(pod)


def test_oomkilled_pod_is_diagnosed():
    result = run(k8s_pod=OOM)
    assert result.status == "diagnosed"
    assert result.selected.failure_type_id == "FT011"


def test_pod_list_is_accepted():
    listing = json.dumps({"kind": "List", "items": [json.loads(EXIT137), json.loads(OOM)]})
    assert run(k8s_pod=listing).status == "diagnosed"


def test_env_secrets_are_neither_reported_nor_break_parsing():
    env = [{"name": "DB_PASSWORD", "value": "hunter2-not-real"}]
    result = run(k8s_pod=edited(lambda p: p["spec"]["containers"][0].update(env=env)))
    assert result.status == "diagnosed"
    assert "hunter2" not in json.dumps(result.evidence_list)


@pytest.mark.parametrize("pod", [
    EXIT137,
    edited(lambda p: p["spec"]["containers"][0].pop("resources")),
    edited(lambda p: p["status"]["containerStatuses"][0]["lastState"]["terminated"].update(reason="Error")),
], ids=["exit137", "no-memory-limit", "plain-error"])
def test_without_proof_it_abstains(pod):
    assert run(k8s_pod=pod).status == "abstained"


def test_missing_env_log_alone_still_abstains():
    assert run(traceback=LOG).status == "abstained"


def test_wrong_input_is_reported_not_ignored():
    assert run(k8s_pod="NAME READY STATUS").status == "analysis_failed"
