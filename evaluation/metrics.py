"""مقاييس جودة التشخيص، محسوبة من نتائج الـharness فقط.

قواعد ثابتة:
- الامتناع حالة مستقلة، مش Failure Type. الأنواع غير المدعومة مبتتحولش
  لـclass اسمه "abstention" في الـmacro F1؛ الـmacro F1 بيتحسب على الأنواع
  المدعومة بس (FT001-FT003)، والامتناع بيتقاس بمعدلات مستقلة.
- معدل التشخيص الغلط بيتحسب على الحوادث اللي المتوقع فيها امتناع.
- جدول المعايرة وصفي (bucket ← عدد ← نسبة صح)، مش تقدير احتمالي.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Protocol, Sequence, Tuple

NOT_DIAGNOSED = "NOT_DIAGNOSED"
ABSTAIN = "ABSTAIN"

CLASSIFICATION_CORRECT_DIAGNOSIS = "correct_diagnosis"
CLASSIFICATION_WRONG_TYPE = "wrong_type"
CLASSIFICATION_INCORRECT_ABSTENTION = "incorrect_abstention"
CLASSIFICATION_CORRECT_ABSTENTION = "correct_abstention"
CLASSIFICATION_FALSE_DIAGNOSIS = "false_diagnosis"

CLASSIFICATIONS: Tuple[str, ...] = (
    CLASSIFICATION_CORRECT_DIAGNOSIS,
    CLASSIFICATION_WRONG_TYPE,
    CLASSIFICATION_INCORRECT_ABSTENTION,
    CLASSIFICATION_CORRECT_ABSTENTION,
    CLASSIFICATION_FALSE_DIAGNOSIS,
)


class IncidentResultLike(Protocol):
    """الحد الأدنى اللي المقاييس محتاجاه من نتيجة حادثة واحدة."""

    incident_id: str
    expected_outcome: str
    expected_failure_type_id: object
    actual_failure_type_id: object
    confidence: object
    classification: str
    tags: Sequence[str]


@dataclass(frozen=True)
class TypeScore:
    failure_type_id: str
    support: int
    predicted: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float

    def to_dict(self) -> Dict[str, object]:
        return {
            "failure_type_id": self.failure_type_id,
            "support": self.support,
            "predicted": self.predicted,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class Metrics:
    total_incidents: int
    expected_diagnose: int
    expected_abstain: int
    per_type: Dict[str, TypeScore]
    macro_f1_supported: float
    confusion_matrix: Dict[str, Dict[str, int]]
    false_diagnosis_rate: float
    abstention_rate: float
    correct_abstention_rate: float
    incorrect_abstention_rate: float
    decision_error_rate: float
    confidence_calibration: Dict[str, Dict[str, object]]
    classification_counts: Dict[str, int]
    by_tag: Dict[str, Dict[str, int]]

    def to_dict(self) -> Dict[str, object]:
        return {
            "total_incidents": self.total_incidents,
            "expected_diagnose": self.expected_diagnose,
            "expected_abstain": self.expected_abstain,
            "per_type": {
                type_id: score.to_dict() for type_id, score in sorted(self.per_type.items())
            },
            "macro_f1_supported": self.macro_f1_supported,
            "confusion_matrix": {
                expected_state: dict(sorted(actual.items()))
                for expected_state, actual in sorted(self.confusion_matrix.items())
            },
            "false_diagnosis_rate": self.false_diagnosis_rate,
            "abstention_rate": self.abstention_rate,
            "correct_abstention_rate": self.correct_abstention_rate,
            "incorrect_abstention_rate": self.incorrect_abstention_rate,
            "decision_error_rate": self.decision_error_rate,
            "confidence_calibration": {
                bucket: dict(sorted(values.items()))
                for bucket, values in sorted(self.confidence_calibration.items())
            },
            "classification_counts": dict(sorted(self.classification_counts.items())),
            "by_tag": {
                tag: dict(sorted(counts.items())) for tag, counts in sorted(self.by_tag.items())
            },
        }


def _ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 4)


def _f1(precision: float, recall: float) -> float:
    if precision + recall <= 0:
        return 0.0
    return round(2 * precision * recall / (precision + recall), 4)


def compute_metrics(
    results: Sequence[IncidentResultLike],
    supported_types: Sequence[str],
) -> Metrics:
    """بيحسب كل المقاييس من نتائج الـharness، من غير أي حالة عالمية."""
    total = len(results)
    expected_diagnose = [r for r in results if r.expected_outcome == "diagnose"]
    expected_abstain = [r for r in results if r.expected_outcome == "abstain"]

    per_type: Dict[str, TypeScore] = {}
    for failure_type_id in supported_types:
        support = sum(
            1 for r in expected_diagnose if r.expected_failure_type_id == failure_type_id
        )
        predicted = sum(
            1 for r in results if r.actual_failure_type_id == failure_type_id
        )
        true_positives = sum(
            1
            for r in results
            if r.expected_failure_type_id == failure_type_id
            and r.actual_failure_type_id == failure_type_id
        )
        false_positives = predicted - true_positives
        false_negatives = support - true_positives
        precision = _ratio(true_positives, predicted)
        recall = _ratio(true_positives, support)
        per_type[failure_type_id] = TypeScore(
            failure_type_id=failure_type_id,
            support=support,
            predicted=predicted,
            true_positives=true_positives,
            false_positives=false_positives,
            false_negatives=false_negatives,
            precision=precision,
            recall=recall,
            f1=_f1(precision, recall),
        )

    macro_f1 = (
        round(sum(score.f1 for score in per_type.values()) / len(per_type), 4)
        if per_type
        else 0.0
    )

    confusion: Dict[str, Dict[str, int]] = {}
    for result in results:
        expected_state = result.expected_failure_type_id or ABSTAIN
        actual_state = result.actual_failure_type_id or NOT_DIAGNOSED
        confusion.setdefault(expected_state, {})
        confusion[expected_state][actual_state] = (
            confusion[expected_state].get(actual_state, 0) + 1
        )
    expected_states = sorted(confusion)
    actual_states = sorted(
        {actual for row in confusion.values() for actual in row}
        | {result.actual_failure_type_id or NOT_DIAGNOSED for result in results}
    )
    confusion = {
        expected_state: {
            actual_state: confusion[expected_state].get(actual_state, 0)
            for actual_state in actual_states
        }
        for expected_state in expected_states
    }

    classification_counts = {name: 0 for name in CLASSIFICATIONS}
    for result in results:
        classification_counts[result.classification] = (
            classification_counts.get(result.classification, 0) + 1
        )

    false_diagnoses = sum(
        1 for r in expected_abstain if r.actual_failure_type_id is not None
    )
    correct_abstentions = sum(
        1
        for r in expected_abstain
        if r.classification == CLASSIFICATION_CORRECT_ABSTENTION
    )
    incorrect_abstentions = sum(
        1
        for r in expected_diagnose
        if r.classification == CLASSIFICATION_INCORRECT_ABSTENTION
    )
    wrong_types = sum(
        1 for r in expected_diagnose if r.classification == CLASSIFICATION_WRONG_TYPE
    )

    calibration: Dict[str, Dict[str, object]] = {}
    for result in results:
        if result.actual_failure_type_id is None or result.confidence is None:
            continue
        bucket = f"{float(result.confidence):.2f}"
        entry = calibration.setdefault(
            bucket, {"diagnoses": 0, "correct": 0, "incorrect": 0, "accuracy": 0.0}
        )
        entry["diagnoses"] = int(entry["diagnoses"]) + 1
        if result.classification == CLASSIFICATION_CORRECT_DIAGNOSIS:
            entry["correct"] = int(entry["correct"]) + 1
        else:
            entry["incorrect"] = int(entry["incorrect"]) + 1
    for entry in calibration.values():
        entry["accuracy"] = _ratio(int(entry["correct"]), int(entry["diagnoses"]))

    by_tag: Dict[str, Dict[str, int]] = {}
    for result in results:
        for tag in result.tags:
            entry = by_tag.setdefault(
                tag, {"incidents": 0, **{name: 0 for name in CLASSIFICATIONS}}
            )
            entry["incidents"] += 1
            entry[result.classification] = entry.get(result.classification, 0) + 1

    return Metrics(
        total_incidents=total,
        expected_diagnose=len(expected_diagnose),
        expected_abstain=len(expected_abstain),
        per_type=per_type,
        macro_f1_supported=macro_f1,
        confusion_matrix=confusion,
        false_diagnosis_rate=_ratio(false_diagnoses, len(expected_abstain)),
        abstention_rate=_ratio(
            sum(1 for r in results if r.actual_failure_type_id is None), total
        ),
        correct_abstention_rate=_ratio(correct_abstentions, len(expected_abstain)),
        incorrect_abstention_rate=_ratio(incorrect_abstentions, len(expected_diagnose)),
        decision_error_rate=_ratio(
            wrong_types + incorrect_abstentions, len(expected_diagnose)
        ),
        confidence_calibration=calibration,
        classification_counts=classification_counts,
        by_tag=by_tag,
    )
