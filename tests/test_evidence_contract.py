"""
tests/test_evidence_contract.py
-----------------------------------------------------------------------------
The evidence schema is validated in production at the seam between
EvidenceBuilder (producer) and RuleEngine (consumer).

These tests use the real pipeline and the real schema. They prove:
- real builder output passes;
- a violating field stops the run before the rule engine sees it;
- the one field the contract does not own (the caller's analysis_id format)
  is checked for consistency instead, so the evaluation harness keeps working
  with corpus incident ids.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import pipeline as pipeline_module
from pipeline import (
    AnalysisPipeline,
    EvidenceContractError,
    PipelineInput,
    validate_evidence_contract,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_CONFIG_PATH = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

GIT_DIFF = """\
diff --git a/.env b/.env
index abc1234..def5678 100644
--- a/.env
+++ b/.env
@@ -1,3 +1,2 @@
 DEBUG=true
-PORT=8000
 SECRET_KEY=xyz
"""

TRACEBACK = """\
Traceback (most recent call last):
  File "app.py", line 42, in <module>
    port = os.environ['PORT']
KeyError: 'PORT'
ERROR:    Application startup failed. Exiting.
"""


@pytest.fixture(scope="module")
def real_pipeline() -> AnalysisPipeline:
    return AnalysisPipeline.from_config_files(
        rules_config_path=RULES_CONFIG_PATH, taxonomy_path=TAXONOMY_PATH
    )


@pytest.fixture(scope="module")
def real_evidence(real_pipeline):
    result = real_pipeline.run(
        PipelineInput(
            analysis_id="AR20260101-001",
            sources={"traceback": TRACEBACK, "git_diff": GIT_DIFF},
        )
    )
    assert result.evidence_list, "the fixture needs real evidence to test the contract"
    return result.evidence_list


def test_real_builder_output_satisfies_the_schema(real_evidence):
    validate_evidence_contract(real_evidence)


def test_invalid_source_enum_is_refused(real_evidence):
    broken = [dict(real_evidence[0], source="network_capture")]
    with pytest.raises(EvidenceContractError) as exc_info:
        validate_evidence_contract(broken)
    assert "network_capture" in str(exc_info.value)


def test_missing_required_field_is_refused(real_evidence):
    broken = dict(real_evidence[0])
    broken.pop("producer_version")
    with pytest.raises(EvidenceContractError) as exc_info:
        validate_evidence_contract([broken])
    assert "producer_version" in str(exc_info.value)


def test_unexpected_extra_field_is_refused(real_evidence):
    broken = [dict(real_evidence[0], smuggled_field="value")]
    with pytest.raises(EvidenceContractError):
        validate_evidence_contract(broken)


def test_wrong_type_for_an_integer_field_is_refused(real_evidence):
    broken = [dict(real_evidence[0], schema_version="1")]
    with pytest.raises(EvidenceContractError):
        validate_evidence_contract(broken)


def test_inconsistent_analysis_ids_are_refused(real_evidence):
    broken = [
        dict(real_evidence[0], id="E1"),
        dict(real_evidence[0], id="E2", analysis_id="AR20260101-999"),
    ]
    with pytest.raises(EvidenceContractError) as exc_info:
        validate_evidence_contract(broken)
    assert "analysis_id" in str(exc_info.value)


def test_empty_analysis_id_is_refused(real_evidence):
    broken = [dict(item, analysis_id="") for item in real_evidence]
    with pytest.raises(EvidenceContractError):
        validate_evidence_contract(broken)


def test_non_production_analysis_id_format_is_accepted(real_evidence):
    """The evaluation harness uses corpus ids (INC-...); the seam does not own that format."""
    corpus_ids = [dict(item, analysis_id="INC-ABST-03") for item in real_evidence]
    validate_evidence_contract(corpus_ids)


def test_run_stops_before_the_rule_engine_on_a_violation(real_pipeline, monkeypatch):
    real_build = real_pipeline._evidence_builder.build_evidence

    def _build_with_a_broken_source(**kwargs):
        produced = real_build(**kwargs)
        return [dict(item, source="not_a_real_source") for item in produced]

    def _rule_engine_must_not_run(**kwargs):
        raise AssertionError("the rule engine must never see invalid evidence")

    monkeypatch.setattr(real_pipeline._evidence_builder, "build_evidence", _build_with_a_broken_source)
    monkeypatch.setattr(real_pipeline._rule_engine, "decide", _rule_engine_must_not_run)

    result = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-002", sources={"traceback": TRACEBACK})
    )

    # represented as analysis_failed, not raised and never a diagnosis/abstention
    assert result.status == "analysis_failed"
    assert result.reason_code == "ANALYSIS_ERROR"
    assert result.selected is None
    assert result.evidence_list == []
    assert result.hypotheses == []
    assert result.decision.detail == (
        "The evidence contract was violated; the analysis could not be completed."
    )
    # the invalid evidence value never appears in the result
    assert "not_a_real_source" not in repr(result.decision.to_dict())
    # extraction reporting survives: the request still says what ran
    assert result.extraction


def test_validation_is_wired_into_run_not_just_defined(real_pipeline, monkeypatch):
    calls = []

    def _spy(evidence_list):
        calls.append(len(evidence_list))

    monkeypatch.setattr(pipeline_module, "validate_evidence_contract", _spy)
    real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-003", sources={"traceback": TRACEBACK})
    )
    assert calls and calls[0] >= 1


# ---------------------------------------------------------------------------
# Sprint 8 remediation, TD-010: the id adapter is explicit, not permissive
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "analysis_id",
    [
        "AR20260101-001",
        "AR19991231-99999",
        "AR20260716-REGRESSION-002",
        "AR-TEST-FRAME-001",
        "INC-ABST-03",
        "INC-FT001-01",
    ],
)
def test_accepted_id_formats_pass(real_evidence, analysis_id):
    validate_evidence_contract([dict(item, analysis_id=analysis_id) for item in real_evidence])


@pytest.mark.parametrize(
    "analysis_id",
    [
        "",
        "AR123-1",  # too few digits in the date part
        "AR",  # prefix only
        "XR20260101-001",  # unknown prefix
        "AR20260101_001",  # wrong separator
        "inc-abst-01",  # corpus format is upper case only
        "INC_ABST_03",  # wrong separator
        "INC--03",  # empty segment
        "evidence-1",  # arbitrary
    ],
)
def test_arbitrary_ids_cannot_bypass_validation(real_evidence, analysis_id):
    broken = [dict(item, analysis_id=analysis_id) for item in real_evidence]
    with pytest.raises(EvidenceContractError):
        validate_evidence_contract(broken)


def test_validation_does_not_rewrite_the_original_ids(real_evidence):
    original = [dict(item) for item in real_evidence]
    for item in original:
        item["analysis_id"] = "INC-ABST-03"
    snapshot = [dict(item) for item in original]

    validate_evidence_contract(original)

    assert original == snapshot
    assert {item["analysis_id"] for item in original} == {"INC-ABST-03"}


def test_the_frozen_schema_keeps_its_own_pattern():
    import json as _json

    schema = _json.loads(
        (PROJECT_ROOT / "schemas" / "evidence.schema.json").read_text(encoding="utf-8")
    )
    assert schema["properties"]["analysis_id"]["pattern"] == "^AR[0-9]{8}-[0-9]{3,}$"


def test_a_real_corpus_incident_still_validates():
    from evaluation.corpus import load_corpus
    from evaluation.harness import build_pipeline, load_taxonomy_entries

    taxonomy = load_taxonomy_entries()
    incident = next(
        item for item in load_corpus(taxonomy_index=taxonomy) if item.incident_id == "INC-ABST-03"
    )
    pipeline = build_pipeline()
    sources = {name: incident.sources[name] for name in sorted(incident.sources)}
    result = pipeline.run(PipelineInput(analysis_id=incident.incident_id, sources=sources))

    validate_evidence_contract(result.evidence_list)
    assert all(item["analysis_id"] == "INC-ABST-03" for item in result.evidence_list)
