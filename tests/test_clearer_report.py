"""Wave 3 clearer report: verdict first, contradicting evidence stated,
confidence labeled as a rule weight, guaranteed next step, additive JSON.

Corpus cases are the real incidents; presentation only, so every outcome
must match what the engine already decided before this wave.
"""
from __future__ import annotations

import json

import pytest

from evaluation.corpus import load_corpus
from evaluation.harness import build_pipeline, load_taxonomy_entries
from pipeline import PipelineInput
from reporting.incident_report_renderer import IncidentReportRenderer
from reporting.json_report import build_json_report
from reporting.missing_evidence import missing_evidence, next_steps

ANALYSIS_ID = "AR20261230-001"

# incident -> (status, reason_code or label)
CASES = {
    "INC-FT001-10": ("diagnosed", "missing_environment_variable"),
    "INC-FT011-01": ("diagnosed", "container_memory_limit_oom"),
    "INC-FT013-01": ("diagnosed", "missing_config_object"),
    "INC-FT001-01": ("abstained", "INSUFFICIENT_EVIDENCE"),
    "INC-DECOY-01": ("abstained", "INSUFFICIENT_EVIDENCE"),
    "INC-DECOY-04": ("abstained", "CONFLICTING_EVIDENCE"),
    "INC-ABST-01": ("abstained", "NO_MATCHING_EVIDENCE"),
}


@pytest.fixture(scope="module")
def pipeline():
    return build_pipeline()


@pytest.fixture(scope="module")
def corpus():
    return {i.incident_id: i for i in load_corpus(taxonomy_index=load_taxonomy_entries())}


def run_incident(pipeline, corpus, incident_id):
    incident = corpus[incident_id]
    sources = {name: incident.sources[name] for name in sorted(incident.sources)}
    return pipeline.run(PipelineInput(analysis_id=ANALYSIS_ID, sources=sources))


def render(pipeline, result):
    renderer = IncidentReportRenderer(fix_hints=pipeline._rules_config.fix_hints)
    confidence = result.selected.score if result.selected else None
    severity = None
    if result.selected:
        severity = pipeline._taxonomy_index[result.selected.failure_type_id]["default_severity"]
    return renderer.render(result, confidence=confidence, severity=severity)


def json_report(pipeline, result):
    confidence = result.selected.score if result.selected else None
    return build_json_report(
        result, confidence, pipeline._taxonomy_index,
        pipeline._rules_config.fix_hints)


@pytest.mark.parametrize("incident_id", sorted(CASES))
def test_outcome_unchanged_and_report_complete(pipeline, corpus, incident_id):
    status, expected = CASES[incident_id]
    result = run_incident(pipeline, corpus, incident_id)
    assert result.decision.status == status
    if status == "diagnosed":
        assert result.selected.label == expected
    else:
        assert result.decision.reason_code == expected

    text = render(pipeline, result)
    # Verdict before extraction; contradicting section always stated;
    # a next step is always present.
    assert text.index("Root Cause Analysis") < text.index("Extraction:")
    assert "Contradicting Evidence:" in text
    assert "Next Step:" in text or "Missing Evidence / Next Step:" in text
    assert "Deterministic placeholder" not in text
    assert not any(line.strip().endswith("%") for line in text.splitlines()
                   if "onfidence" in line)

    document = json_report(pipeline, result)
    assert document["schema_version"] == 1
    assert document["status"] == status
    assert document["next_steps"]
    assert "contradicting_evidence" in document
    assert "candidates" in document
    if status == "diagnosed":
        assert document["root_cause"]["label"] == expected
        assert document["root_cause"]["confidence_kind"] == "rule_weight"
        assert "Confidence (rule weight, not a probability):" in text
        assert "Deterministic guidance for" in text
    else:
        assert document["root_cause"] is None
        assert document["reason_code"] == expected
        assert document["missing_evidence"]


def test_diagnosed_golden_sections(pipeline, corpus):
    result = run_incident(pipeline, corpus, "INC-FT001-10")
    text = render(pipeline, result)
    assert "Root Cause: Missing environment variable (FT001)" in text
    assert "Supporting Evidence:" in text
    assert "rule CR022" in text
    assert "Contradicting Evidence:\n  None found." in text
    document = json_report(pipeline, result)
    assert document["contradicting_evidence"] == []
    assert document["candidates"][0]["label"] == "missing_environment_variable"
    assert document["candidates"][0]["score_kind"] == "rule_weight"
    assert all(e["polarity"] == "supports" for e in document["evidence"])


def test_conflicting_names_the_contradicting_evidence(pipeline, corpus):
    result = run_incident(pipeline, corpus, "INC-DECOY-04")
    text = render(pipeline, result)
    assert "CONFLICTING_EVIDENCE" in text
    assert "Contradicting Evidence:" in text
    assert "[-]" in text and "rule CT001" in text
    assert "None found." not in text
    assert "not accepted: contradicted by attributable evidence" in text
    document = json_report(pipeline, result)
    assert document["sufficiency_detail"] == "decisive_contradiction"
    assert len(document["contradicting_evidence"]) == 1
    item = document["contradicting_evidence"][0]
    assert item["rule_id"] == "CT001"
    assert item["polarity"] == "contradicts"
    assert item["target_hypothesis_id"] == "RC_port_conflict"


def test_insufficient_states_why_not(pipeline, corpus):
    result = run_incident(pipeline, corpus, "INC-FT001-01")
    assert result.decision.sufficiency_detail in (
        "proven_context_missing", "min_supporting_evidence", "min_score")
    text = render(pipeline, result)
    assert "not accepted:" in text
    assert json_report(pipeline, result)["sufficiency_detail"] == \
        result.decision.sufficiency_detail


def test_json_back_compat_old_keys(pipeline, corpus):
    for incident_id in CASES:
        document = json_report(pipeline, run_incident(pipeline, corpus, incident_id))
        for key in ("schema_version", "status", "reason_code", "root_cause",
                    "evidence", "missing_evidence", "extraction"):
            assert key in document, (incident_id, key)
        for item in document["evidence"]:
            for key in ("id", "source", "type", "rule_id", "line",
                        "relation", "summary"):
                assert key in item, (incident_id, key)
        if document["root_cause"]:
            for key in ("id", "label", "failure_type_id", "type", "severity",
                        "confidence", "description", "suggested_fix"):
                assert key in document["root_cause"], (incident_id, key)


def test_determinism_byte_identical(pipeline, corpus):
    for incident_id in CASES:
        result = run_incident(pipeline, corpus, incident_id)
        assert render(pipeline, result) == render(pipeline, result)
        first = json.dumps(json_report(pipeline, result), sort_keys=True)
        second = json.dumps(json_report(pipeline, result), sort_keys=True)
        assert first == second


def test_next_steps_never_empty(pipeline, corpus):
    for incident_id in CASES:
        result = run_incident(pipeline, corpus, incident_id)
        assert next_steps(result, pipeline._rules_config.fix_hints)
        if result.decision.status != "diagnosed":
            assert missing_evidence(result)


def test_redaction_preserved_in_new_sections(pipeline):
    secret = "sk-live-1234567890abcdef"
    sources = {"docker_output": (
        "api-1  | Traceback (most recent call last):\n"
        "api-1  |   File \"/app/db.py\", line 23, in connect\n"
        f"api-1  | KeyError: 'DATABASE_URL' token={secret}\n"
        "api-1  | ERROR:    Application startup failed. Exiting.\n")}
    result = pipeline.run(PipelineInput(analysis_id=ANALYSIS_ID, sources=sources))
    assert secret not in render(pipeline, result)
    assert secret not in json.dumps(json_report(pipeline, result))
