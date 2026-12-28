"""التحقق من بنية الـcorpus المُعنوَن وتغطيته للأنواع.

الاختبارات دي بتقرا بيانات فقط: مفيش تشغيل للـpipeline هنا (ده شغل
test_evaluation_harness.py)، ومفيش أي تعديل في كود الإنتاج.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Optional

import pytest
import yaml

from evaluation.corpus import (
    INCIDENTS_DIR,
    CorpusValidationError,
    check_coverage,
    load_corpus,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

MINIMUM_INCIDENTS = 30
SUPPORTED_TYPES = ("FT001", "FT002", "FT003", "FT007", "FT009", "FT010", "FT011", "FT012", "FT013", "FT014", "FT015")
UNSUPPORTED_TYPES = ("FT004", "FT005", "FT006", "FT007", "FT008", "FT009", "FT010")


def load_taxonomy() -> Dict[str, dict]:
    with TAXONOMY_PATH.open(encoding="utf-8") as handle:
        taxonomy = yaml.safe_load(handle)
    return {entry["id"]: entry for entry in taxonomy["failure_types"]}


def build_incident(
    root: Path,
    incident_id: str,
    *,
    outcome: str = "diagnose",
    failure_type: Optional[str] = "FT001",
    root_cause_label: Optional[str] = "missing_environment_variable",
    key_evidence: Optional[list] = None,
    sources: Optional[Dict[str, str]] = None,
    files: Optional[Dict[str, str]] = None,
    rationale: str = "حادثة اختبارية للتحقق من صحة البنية، مش جزء من الـcorpus الحقيقي.",
    tags: Optional[list] = None,
    environment: str = "production",
    directory_name: Optional[str] = None,
) -> Path:
    incident_dir = root / (directory_name or incident_id)
    incident_dir.mkdir(parents=True, exist_ok=True)

    source_files = files if files is not None else {"traceback.txt": 'KeyError: "PORT"\n'}
    for name, content in source_files.items():
        (incident_dir / name).write_text(content, encoding="utf-8")

    payload = {
        "schema_version": 1,
        "id": incident_id,
        "description": "حادثة اختبارية.",
        "environment": environment,
        "sources": sources if sources is not None else {"traceback": "traceback.txt"},
        "expected": {
            "outcome": outcome,
            "failure_type": failure_type,
            "root_cause_label": root_cause_label,
            "key_evidence": key_evidence if key_evidence is not None else [],
        },
        "rationale": rationale,
        "tags": tags if tags is not None else ["supported", "ft001"],
    }
    (incident_dir / "incident.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return incident_dir


def test_real_corpus_loads_and_is_sorted():
    incidents = load_corpus(taxonomy_index=load_taxonomy())

    assert len(incidents) >= MINIMUM_INCIDENTS
    ids = [incident.incident_id for incident in incidents]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


def test_real_corpus_has_no_coverage_problems():
    taxonomy = load_taxonomy()
    incidents = load_corpus(taxonomy_index=taxonomy)

    assert check_coverage(incidents, taxonomy, MINIMUM_INCIDENTS) == []


def test_every_incident_has_existing_non_empty_fixture():
    for incident in load_corpus(taxonomy_index=load_taxonomy()):
        assert incident.sources, incident.incident_id
        for source_name, text in incident.sources.items():
            assert source_name, incident.incident_id
            assert text.strip(), f"{incident.incident_id}/{source_name} فاضي"


def test_supported_types_have_a_diagnose_incident():
    incidents = load_corpus(taxonomy_index=load_taxonomy())

    for failure_type in SUPPORTED_TYPES:
        matching = [
            incident
            for incident in incidents
            if incident.expected.outcome == "diagnose"
            and incident.expected.failure_type_id == failure_type
        ]
        assert matching, f"مفيش حادثة diagnose للنوع المدعوم {failure_type}"


def test_unsupported_types_have_an_abstain_incident():
    incidents = load_corpus(taxonomy_index=load_taxonomy())

    for failure_type in UNSUPPORTED_TYPES:
        matching = [
            incident
            for incident in incidents
            if incident.expected.outcome == "abstain"
            and failure_type.lower() in incident.tags
        ]
        assert matching, f"مفيش حادثة abstain للنوع غير المدعوم {failure_type}"


def test_corpus_covers_all_three_abstention_kinds():
    incidents = load_corpus(taxonomy_index=load_taxonomy())
    tags = {tag for incident in incidents for tag in incident.tags}

    for tag in ("decoy", "genuine_abstention", "unsupported"):
        assert tag in tags, f"الـcorpus مفيهوش حالات من نوع '{tag}'"


def test_coverage_reports_missing_unsupported_type(tmp_path):
    taxonomy = load_taxonomy()
    build_incident(tmp_path, "INC-FT001-01", tags=["supported", "ft001"])
    incidents = load_corpus(tmp_path, taxonomy_index=taxonomy)

    problems = check_coverage(incidents, taxonomy, minimum_incidents=1)

    assert any("FT010" in problem for problem in problems)
    assert any("FT004" in problem for problem in problems)


def test_coverage_reports_missing_diagnose_for_supported_type(tmp_path):
    taxonomy = load_taxonomy()
    build_incident(
        tmp_path,
        "INC-ABST-01",
        outcome="abstain",
        failure_type=None,
        root_cause_label=None,
        tags=["genuine_abstention"],
    )
    incidents = load_corpus(tmp_path, taxonomy_index=taxonomy)

    problems = check_coverage(incidents, taxonomy, minimum_incidents=1)

    assert any("FT001" in problem and "diagnose" in problem for problem in problems)


def test_duplicate_incident_id_is_rejected(tmp_path):
    build_incident(tmp_path, "INC-FT001-01")
    build_incident(tmp_path, "INC-FT001-01", directory_name="INC-FT001-01-copy")

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "مكرر" in str(excinfo.value)


def test_directory_name_must_match_id(tmp_path):
    build_incident(tmp_path, "INC-FT001-01", directory_name="INC-FT001-99")

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "يطابق اسم المجلد" in str(excinfo.value)


def test_diagnose_requires_failure_type(tmp_path):
    build_incident(tmp_path, "INC-FT001-01", failure_type=None)

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "failure_type" in str(excinfo.value)


def test_abstain_must_not_declare_failure_type(tmp_path):
    build_incident(
        tmp_path,
        "INC-ABST-01",
        outcome="abstain",
        failure_type="FT001",
        root_cause_label=None,
        tags=["genuine_abstention"],
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "الامتناع قرار مستقل" in str(excinfo.value)


def test_abstain_must_not_declare_key_evidence(tmp_path):
    build_incident(
        tmp_path,
        "INC-ABST-01",
        outcome="abstain",
        failure_type=None,
        root_cause_label=None,
        key_evidence=[{"source": "traceback", "kind": "key_error"}],
        tags=["genuine_abstention"],
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "key_evidence" in str(excinfo.value)


def test_unknown_source_name_is_rejected(tmp_path):
    build_incident(
        tmp_path,
        "INC-FT001-01",
        sources={"not_a_source": "traceback.txt"},
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "source" in str(excinfo.value)


def test_missing_fixture_file_is_rejected(tmp_path):
    build_incident(
        tmp_path,
        "INC-FT001-01",
        sources={"traceback": "missing.txt"},
        files={},
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "غير موجود" in str(excinfo.value)


def test_empty_fixture_file_is_rejected(tmp_path):
    build_incident(
        tmp_path,
        "INC-FT001-01",
        files={"traceback.txt": "   \n\n"},
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "فاضي" in str(excinfo.value)


def test_fixture_path_outside_incident_directory_is_rejected(tmp_path):
    build_incident(
        tmp_path,
        "INC-FT001-01",
        sources={"traceback": "../escape.txt"},
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "نسبي" in str(excinfo.value)


def test_short_rationale_is_rejected(tmp_path):
    build_incident(tmp_path, "INC-FT001-01", rationale="عطل.")

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "rationale" in str(excinfo.value)


def test_failure_type_must_exist_in_taxonomy(tmp_path):
    build_incident(tmp_path, "INC-FT099-01", failure_type="FT099")

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path, taxonomy_index=load_taxonomy())

    assert "FT099" in str(excinfo.value)


def test_invalid_environment_is_rejected(tmp_path):
    build_incident(tmp_path, "INC-FT001-01", environment="datacenter")

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "environment" in str(excinfo.value)


def test_key_evidence_unknown_field_is_rejected(tmp_path):
    build_incident(
        tmp_path,
        "INC-FT001-01",
        key_evidence=[{"source": "traceback", "line_number": 3}],
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "حقول غير معروفة" in str(excinfo.value)


def test_key_evidence_unknown_kind_is_rejected(tmp_path):
    build_incident(
        tmp_path,
        "INC-FT001-01",
        key_evidence=[{"source": "traceback", "kind": "not_a_kind"}],
    )

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert "kind" in str(excinfo.value)


def test_validation_collects_all_problems_at_once(tmp_path):
    build_incident(tmp_path, "INC-FT001-01", environment="datacenter", rationale="عطل.")

    with pytest.raises(CorpusValidationError) as excinfo:
        load_corpus(tmp_path)

    assert len(excinfo.value.problems) >= 2


def test_real_corpus_incidents_live_in_the_corpus_directory():
    for incident in load_corpus(taxonomy_index=load_taxonomy()):
        assert incident.incident_id.startswith("INC-")
        assert incident.path.is_dir()
        assert incident.path.parent == INCIDENTS_DIR
