"""اختبارات حساب المقاييس على نتائج مصطنعة (من غير تشغيل الـpipeline)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

from evaluation.metrics import (
    CLASSIFICATION_CORRECT_ABSTENTION,
    CLASSIFICATION_CORRECT_DIAGNOSIS,
    CLASSIFICATION_FALSE_DIAGNOSIS,
    CLASSIFICATION_INCORRECT_ABSTENTION,
    CLASSIFICATION_WRONG_TYPE,
    NOT_DIAGNOSED,
    compute_metrics,
)

SUPPORTED = ("FT001", "FT002", "FT003")


@dataclass(frozen=True)
class FakeResult:
    incident_id: str
    expected_outcome: str
    expected_failure_type_id: Optional[str]
    actual_failure_type_id: Optional[str]
    confidence: Optional[float]
    classification: str
    tags: Tuple[str, ...] = ()


def build_results() -> Sequence[FakeResult]:
    return (
        FakeResult("INC-1", "diagnose", "FT001", "FT001", 0.55, CLASSIFICATION_CORRECT_DIAGNOSIS, ("supported", "ft001")),
        FakeResult("INC-2", "diagnose", "FT001", "FT002", 0.60, CLASSIFICATION_WRONG_TYPE, ("supported", "ft001")),
        FakeResult("INC-3", "diagnose", "FT002", None, None, CLASSIFICATION_INCORRECT_ABSTENTION, ("supported", "ft002")),
        FakeResult("INC-4", "abstain", None, "FT001", 0.55, CLASSIFICATION_FALSE_DIAGNOSIS, ("decoy",)),
        FakeResult("INC-5", "abstain", None, None, None, CLASSIFICATION_CORRECT_ABSTENTION, ("genuine_abstention",)),
    )


def test_per_type_precision_recall_and_f1():
    metrics = compute_metrics(build_results(), SUPPORTED)

    ft001 = metrics.per_type["FT001"]
    assert (ft001.support, ft001.predicted) == (2, 2)
    assert (ft001.true_positives, ft001.false_positives, ft001.false_negatives) == (1, 1, 1)
    assert (ft001.precision, ft001.recall, ft001.f1) == (0.5, 0.5, 0.5)

    ft002 = metrics.per_type["FT002"]
    assert (ft002.support, ft002.predicted) == (1, 1)
    assert (ft002.true_positives, ft002.false_positives, ft002.false_negatives) == (0, 1, 1)
    assert (ft002.precision, ft002.recall, ft002.f1) == (0.0, 0.0, 0.0)

    ft003 = metrics.per_type["FT003"]
    assert (ft003.support, ft003.predicted, ft003.f1) == (0, 0, 0.0)


def test_macro_f1_is_over_the_three_supported_types_only():
    metrics = compute_metrics(build_results(), SUPPORTED)

    assert metrics.macro_f1_supported == 0.1667
    assert set(metrics.per_type) == set(SUPPORTED)


def test_unsupported_types_never_become_a_class():
    results = list(build_results()) + [
        FakeResult(
            "INC-6",
            "abstain",
            None,
            "FT009",
            0.60,
            CLASSIFICATION_FALSE_DIAGNOSIS,
            ("unsupported", "ft009"),
        )
    ]

    metrics = compute_metrics(results, SUPPORTED)

    assert "FT009" not in metrics.per_type
    assert "abstention" not in {type_id.lower() for type_id in metrics.per_type}
    assert metrics.macro_f1_supported == 0.1667


def test_confusion_matrix_keeps_not_diagnosed_as_its_own_state():
    metrics = compute_metrics(build_results(), SUPPORTED)

    assert metrics.confusion_matrix["FT001"] == {"FT001": 1, "FT002": 1, NOT_DIAGNOSED: 0}
    assert metrics.confusion_matrix["FT002"] == {"FT001": 0, "FT002": 0, NOT_DIAGNOSED: 1}
    assert metrics.confusion_matrix["ABSTAIN"] == {"FT001": 1, "FT002": 0, NOT_DIAGNOSED: 1}
    assert set(metrics.confusion_matrix) == {"FT001", "FT002", "ABSTAIN"}


def test_rates_for_abstention_and_false_diagnosis():
    metrics = compute_metrics(build_results(), SUPPORTED)

    assert metrics.expected_diagnose == 3
    assert metrics.expected_abstain == 2
    assert metrics.false_diagnosis_rate == 0.5
    assert metrics.abstention_rate == 0.4
    assert metrics.correct_abstention_rate == 0.5
    assert metrics.incorrect_abstention_rate == 0.3333
    assert metrics.decision_error_rate == 0.6667


def test_zero_denominators_return_zero_not_error():
    results = (
        FakeResult("INC-1", "diagnose", "FT001", "FT001", 0.55, CLASSIFICATION_CORRECT_DIAGNOSIS),
        FakeResult("INC-2", "diagnose", "FT001", "FT001", 0.90, CLASSIFICATION_CORRECT_DIAGNOSIS),
    )

    metrics = compute_metrics(results, SUPPORTED)

    assert metrics.false_diagnosis_rate == 0.0
    assert metrics.correct_abstention_rate == 0.0
    assert metrics.abstention_rate == 0.0
    assert metrics.incorrect_abstention_rate == 0.0
    assert metrics.decision_error_rate == 0.0


def test_empty_corpus_is_handled():
    metrics = compute_metrics((), SUPPORTED)

    assert metrics.total_incidents == 0
    assert metrics.macro_f1_supported == 0.0
    assert metrics.confusion_matrix == {}
    assert metrics.confidence_calibration == {}


def test_confidence_calibration_is_descriptive_counts():
    metrics = compute_metrics(build_results(), SUPPORTED)

    assert metrics.confidence_calibration["0.55"] == {
        "diagnoses": 2,
        "correct": 1,
        "incorrect": 1,
        "accuracy": 0.5,
    }
    assert metrics.confidence_calibration["0.60"] == {
        "diagnoses": 1,
        "correct": 0,
        "incorrect": 1,
        "accuracy": 0.0,
    }


def test_classification_counts_cover_every_result():
    metrics = compute_metrics(build_results(), SUPPORTED)

    assert sum(metrics.classification_counts.values()) == 5
    assert metrics.classification_counts[CLASSIFICATION_CORRECT_ABSTENTION] == 1


def test_by_tag_breaks_results_down_by_case_kind():
    metrics = compute_metrics(build_results(), SUPPORTED)

    assert metrics.by_tag["decoy"]["incidents"] == 1
    assert metrics.by_tag["decoy"][CLASSIFICATION_FALSE_DIAGNOSIS] == 1
    assert metrics.by_tag["supported"]["incidents"] == 3


def test_metrics_dict_is_sorted_and_json_friendly():
    metrics = compute_metrics(build_results(), SUPPORTED).to_dict()

    assert list(metrics["per_type"]) == ["FT001", "FT002", "FT003"]
    assert list(metrics["confusion_matrix"]) == ["ABSTAIN", "FT001", "FT002"]
