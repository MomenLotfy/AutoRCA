"""Real lab recordings; negative cases are edits of those recordings."""
import json
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "evaluation" / "corpus" / "incidents"


def read(incident, name="pod.json"):
    return (CASES / incident / name).read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-20260101-000000", sources=sources))


def waiting(incident, **change):
    pod = json.loads(read(incident))
    pod["status"]["containerStatuses"][0]["state"]["waiting"].update(change)
    return json.dumps(pod)


@pytest.mark.parametrize("pod,failure", [
    (read("INC-FT012-01"), "FT012"),
    (waiting("INC-FT012-01", reason="ErrImagePull"), "FT012"),
    (read("INC-FT013-01"), "FT013"),
    (waiting("INC-FT013-01", message='secret "db" not found'), "FT013"),
    (waiting("INC-FT013-01", message="couldn't find key URL in ConfigMap default/app"), "FT013"),
], ids=["no-tag", "err-image", "configmap", "secret", "key"])
def test_blocked_start_is_diagnosed(pod, failure):
    result = run(k8s_pod=pod)
    assert result.status == "diagnosed"
    assert result.selected.failure_type_id == failure


@pytest.mark.parametrize("pod", [
    read("INC-DECOY-05"),
    waiting("INC-FT013-01", message="runAsNonRoot and image will run as root"),
    waiting("INC-FT012-01", reason="ContainerCreating"),
], ids=["healthy", "other-config-error", "still-creating"])
def test_without_proof_it_abstains(pod):
    assert run(k8s_pod=pod).status == "abstained"


@pytest.mark.parametrize("wording", ["Address in use", "Address already in use"])
def test_both_libc_wordings_are_a_port_conflict(wording):
    log = read("INC-FT003-05", "previous.log").replace("Address in use", wording)
    result = run(docker_output=log)
    assert result.status == "diagnosed"
    assert result.selected.failure_type_id == "FT003"
