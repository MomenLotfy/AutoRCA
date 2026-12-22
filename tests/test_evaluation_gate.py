"""اختبارات بوابة الانحدار: الـbaseline، المقارنة لكل حادثة، واختبار الـmutation.

اختبار الـmutation بيعدّل نسخة مؤقتة ومعزولة من rules.config.json في tmp_path
وبيبني pipeline منها. مفيش أي كتابة على ملفات الإنتاج المتعقبة، والاختبار
بينتهي بالتحقق من إن ملف الـrules الأصلي ما اتغيرش.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Dict

import pytest

from evaluation.gate import (
    PER_INCIDENT_FIELDS,
    RegressionError,
    assert_matches_baseline,
    compare_to_baseline,
    current_payload,
    load_baseline,
)
from evaluation.harness import (
    DEFAULT_BASELINE_PATH,
    RULES_CONFIG_PATH,
    TAXONOMY_PATH,
    serialize_payload,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INCIDENTS_DIR = PROJECT_ROOT / "evaluation" / "corpus" / "incidents"


@pytest.fixture(scope="module")
def baseline() -> Dict[str, object]:
    return load_baseline(DEFAULT_BASELINE_PATH)


@pytest.fixture(scope="module")
def current() -> Dict[str, object]:
    return current_payload()


def incident_record(payload: Dict[str, object], incident_id: str) -> Dict[str, object]:
    for record in payload["incidents"]:  # type: ignore[index]
        if record["incident_id"] == incident_id:
            return record
    raise AssertionError(f"{incident_id} مش موجود في الـpayload")


def test_repository_baseline_matches_current_engine(baseline, current):
    assert compare_to_baseline(baseline, current) == []


def test_baseline_file_is_canonical_serialization(baseline):
    text = DEFAULT_BASELINE_PATH.read_text(encoding="utf-8")

    assert text == serialize_payload(baseline)


def test_baseline_holds_one_record_per_incident(baseline):
    incidents = baseline["incidents"]
    ids = [record["incident_id"] for record in incidents]

    assert len(incidents) >= 30
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)

    required = {
        "incident_id",
        "expected_outcome",
        "actual_outcome",
        "expected_failure_type_id",
        "actual_failure_type_id",
        "confidence",
        "selected_evidence",
        "classification",
        "explanation",
    }
    for record in incidents:
        assert required.issubset(record), record["incident_id"]


def test_baseline_metrics_are_recorded(baseline):
    metrics = baseline["metrics"]

    assert metrics["total_incidents"] == len(baseline["incidents"])
    for key in (
        "per_type",
        "macro_f1_supported",
        "confusion_matrix",
        "false_diagnosis_rate",
        "abstention_rate",
        "correct_abstention_rate",
        "incorrect_abstention_rate",
        "confidence_calibration",
    ):
        assert key in metrics, key


def test_gate_detects_a_single_incident_decision_change(baseline, current):
    mutated = copy.deepcopy(current)
    record = incident_record(mutated, "INC-FT001-01")
    record["actual_failure_type_id"] = "FT002"
    record["classification"] = "wrong_type"

    problems = compare_to_baseline(baseline, mutated)

    assert any("INC-FT001-01" in problem for problem in problems)
    assert any("actual_failure_type_id" in problem for problem in problems)


def test_gate_detects_single_incident_change_even_when_metrics_unchanged(baseline, current):
    mutated = copy.deepcopy(current)
    record = incident_record(mutated, "INC-FT003-01")
    record["actual_failure_type_id"] = "FT001"
    record["classification"] = "wrong_type"
    # المقاييس سايبينها زي ما هي بالظبط: التغيير الفردي لازم يتكشف لوحده.
    mutated["metrics"] = copy.deepcopy(current["metrics"])

    problems = compare_to_baseline(baseline, mutated)

    assert any("INC-FT003-01" in problem for problem in problems)


def test_gate_detects_unintended_evidence_change(baseline, current):
    mutated = copy.deepcopy(current)
    record = incident_record(mutated, "INC-FT001-04")
    record["selected_evidence"] = list(record["selected_evidence"]) + ["tampered-evidence"]

    problems = compare_to_baseline(baseline, mutated)

    assert any(
        "INC-FT001-04" in problem and "الأدلة" in problem for problem in problems
    )


def test_gate_detects_metric_regression_with_unchanged_incidents(baseline, current):
    mutated = copy.deepcopy(current)
    mutated["metrics"]["macro_f1_supported"] = 0.5

    problems = compare_to_baseline(baseline, mutated)

    assert any("macro_f1_supported" in problem for problem in problems)
    assert any("تراجع" in problem for problem in problems)


def test_gate_reports_improvement_direction(baseline, current):
    mutated = copy.deepcopy(current)
    mutated["metrics"]["per_type"]["FT001"]["f1"] = 1.0

    problems = compare_to_baseline(baseline, mutated)

    assert any("per_type.FT001.f1" in problem and "تحسّن" in problem for problem in problems)


def test_gate_detects_added_and_removed_incidents(baseline, current):
    mutated = copy.deepcopy(current)
    removed = mutated["incidents"].pop(0)
    extra = copy.deepcopy(mutated["incidents"][0])
    extra["incident_id"] = "INC-NEW-01"
    mutated["incidents"].append(extra)

    problems = compare_to_baseline(baseline, mutated)

    assert any(removed["incident_id"] in problem for problem in problems)
    assert any("INC-NEW-01" in problem for problem in problems)


def test_gate_detects_engine_config_change(baseline, current):
    mutated = copy.deepcopy(current)
    mutated["engine"]["rules_config_id"] = (
        baseline["engine"]["rules_config_id"] + "-tampered"
    )

    problems = compare_to_baseline(baseline, mutated)

    assert any("rules_config_id" in problem for problem in problems)


def test_assert_matches_baseline_raises_with_every_problem(baseline, current):
    mutated = copy.deepcopy(current)
    record = incident_record(mutated, "INC-FT001-01")
    record["confidence"] = 0.99
    mutated["metrics"]["abstention_rate"] = 0.0

    with pytest.raises(RegressionError) as excinfo:
        assert_matches_baseline(baseline, mutated)

    assert len(excinfo.value.problems) >= 2


def write_mutated_config(tmp_path: Path, mutate) -> Path:
    config = json.loads(RULES_CONFIG_PATH.read_text(encoding="utf-8"))
    mutate(config)
    target = tmp_path / "rules.config.json"
    target.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def test_mutation_of_decision_gap_is_caught(tmp_path, baseline):
    before = RULES_CONFIG_PATH.read_text(encoding="utf-8")
    mutated_config = write_mutated_config(
        tmp_path,
        lambda config: config["decision_rules"].__setitem__(
            "min_gap_between_top_two", 0.04
        ),
    )

    payload = current_payload(
        rules_config_path=mutated_config,
        taxonomy_path=TAXONOMY_PATH,
        incidents_dir=INCIDENTS_DIR,
    )
    problems = compare_to_baseline(baseline, payload)

    assert problems, "الـgate ماكتشفش تغيير في قاعدة القرار"
    assert any("INC-ABST-03" in problem for problem in problems)
    assert RULES_CONFIG_PATH.read_text(encoding="utf-8") == before


def test_mutation_of_a_rule_weight_is_caught(tmp_path, baseline):
    before = RULES_CONFIG_PATH.read_text(encoding="utf-8")
    mutated_config = write_mutated_config(
        tmp_path,
        lambda config: config["hypothesis_rules"]["FT003"]["links"][0].__setitem__(
            "weight", 0.40
        ),
    )

    payload = current_payload(
        rules_config_path=mutated_config,
        taxonomy_path=TAXONOMY_PATH,
        incidents_dir=INCIDENTS_DIR,
    )
    problems = compare_to_baseline(baseline, payload)

    assert any("INC-FT003-01" in problem for problem in problems)
    assert any(problem.startswith("المقياس") for problem in problems)
    assert RULES_CONFIG_PATH.read_text(encoding="utf-8") == before


def test_mutation_does_not_touch_tracked_rule_files(tmp_path, baseline):
    rules_dir_before = sorted(path.name for path in (PROJECT_ROOT / "rules").iterdir())
    baseline_text_before = DEFAULT_BASELINE_PATH.read_text(encoding="utf-8")

    mutated_config = write_mutated_config(
        tmp_path,
        lambda config: config["decision_rules"].__setitem__("min_score_to_select", 0.95),
    )
    current_payload(
        rules_config_path=mutated_config,
        taxonomy_path=TAXONOMY_PATH,
        incidents_dir=INCIDENTS_DIR,
    )

    assert sorted(path.name for path in (PROJECT_ROOT / "rules").iterdir()) == rules_dir_before
    assert DEFAULT_BASELINE_PATH.read_text(encoding="utf-8") == baseline_text_before


def test_missing_baseline_file_is_reported(tmp_path):
    from evaluation.gate import BaselineMissingError

    with pytest.raises(BaselineMissingError):
        load_baseline(tmp_path / "nope.json")


def test_per_incident_fields_cover_decision_changing_values():
    for field in (
        "actual_outcome",
        "actual_failure_type_id",
        "confidence",
        "classification",
    ):
        assert field in PER_INCIDENT_FIELDS
