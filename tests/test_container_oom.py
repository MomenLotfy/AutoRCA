"""Built on the real recordings; negative cases are edits of those recordings."""
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "evaluation" / "corpus" / "incidents"
EVENTS = (CASES / "INC-FT011-01" / "docker_events.jsonl").read_text()
KERNEL = (CASES / "INC-FT011-01" / "kernel.log").read_text()
KILL = (CASES / "INC-FT011-02" / "docker_events.jsonl").read_text()
STAMP = KERNEL.split()[0]


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-OOM-TEST", sources=sources))


def test_real_oom_is_diagnosed_from_both_sources():
    result = run(docker_events=EVENTS, kernel_log=KERNEL)
    assert result.status == "diagnosed"
    assert result.selected.failure_type_id == "FT011"
    assert {e["source"] for e in result.evidence_list} == {"docker_events", "kernel_log"}


@pytest.mark.parametrize("sources", [
    {"docker_events": KILL},
    {"docker_events": KILL, "kernel_log": KERNEL},
    {"docker_events": EVENTS},
    {"kernel_log": KERNEL},
    {"docker_events": EVENTS, "kernel_log": KERNEL.replace("CONSTRAINT_MEMCG", "CONSTRAINT_NONE")},
    {"docker_events": EVENTS, "kernel_log": KERNEL.replace("oom_memcg=/system.slice/docker-", "oom_memcg=/other.slice/docker-")},
    {"docker_events": EVENTS, "kernel_log": KERNEL.replace(STAMP, "1798285600.000000")},
    {"docker_events": EVENTS, "kernel_log": KERNEL.replace(STAMP, "1798285699.000000")},
], ids=["kill", "kill+other-oom", "no-kernel", "no-docker", "host-oom", "parent-cgroup", "too-old", "after-exit"])
def test_without_proof_it_abstains(sources):
    assert run(**sources).status == "abstained"


@pytest.mark.parametrize("sources", [
    {"docker_events": "not json\n"},
    {"kernel_log": "Dec 26 13:48:13 host kernel: oom-kill:constraint=CONSTRAINT_MEMCG\n"},
])
def test_unreadable_format_is_reported_not_ignored(sources):
    assert run(**sources).status == "analysis_failed"
