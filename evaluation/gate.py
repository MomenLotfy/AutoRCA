"""بوابة الانحدار: بتقارن نتيجة التشغيل الحالية بالـbaseline المسجّل في git.

البوابة snapshot صارمة: أي فرق عن الـbaseline بيفشل، مش التراجع بس. السبب إن
الـcorpus صغير (33 حادثة)، فتغيّر حادثة واحدة ممكن ميبانش في المتوسطات،
وسكوت البوابة على تغيير مقصود أخطر من فشل محتاج تحديث مقصود.

الاستخدام:
    python -m evaluation.gate                  # يقارن ويطبع الفروق
    python -m evaluation.gate --write-baseline # يعيد توليد baseline.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from evaluation.harness import (
    DEFAULT_BASELINE_PATH,
    build_baseline_payload,
    evaluate_corpus,
    serialize_payload,
)

PER_INCIDENT_FIELDS: Tuple[str, ...] = (
    "expected_outcome",
    "actual_outcome",
    "expected_failure_type_id",
    "actual_failure_type_id",
    "actual_root_cause_label",
    "confidence",
    "status",
    "severity",
    "classification",
)

_HIGHER_IS_BETTER_FIELDS = ("macro_f1_supported",)
_HIGHER_IS_BETTER_SUFFIXES = ("precision", "recall", "f1")
_LOWER_IS_BETTER_FIELDS = (
    "false_diagnosis_rate",
    "incorrect_abstention_rate",
    "decision_error_rate",
)


class BaselineMissingError(FileNotFoundError):
    pass


class RegressionError(AssertionError):
    """فروق عن الـbaseline. الرسائل بتسمّي الحادثة أو المقياس اللي اتغير."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems: Tuple[str, ...] = tuple(problems)
        joined = "\n".join(f"- {problem}" for problem in self.problems)
        super().__init__(f"الـgate لقى {len(self.problems)} فرق عن الـbaseline:\n{joined}")


def load_baseline(path: Path = DEFAULT_BASELINE_PATH) -> Dict[str, object]:
    baseline_path = Path(path)
    if not baseline_path.is_file():
        raise BaselineMissingError(f"ملف الـbaseline غير موجود: {baseline_path}")
    return json.loads(baseline_path.read_text(encoding="utf-8"))


def current_payload(
    rules_config_path: Optional[Path] = None,
    taxonomy_path: Optional[Path] = None,
    incidents_dir: Optional[Path] = None,
) -> Dict[str, object]:
    """بيشغّل الـcorpus على محرك القرار الحالي ويرجّع payload بنفس شكل الـbaseline."""
    if rules_config_path is None or taxonomy_path is None or incidents_dir is None:
        corpus_result, metrics, taxonomy = evaluate_corpus()
        return build_baseline_payload(corpus_result, metrics, taxonomy)

    from evaluation.corpus import load_corpus
    from evaluation.harness import (
        build_pipeline,
        load_taxonomy_entries,
        run_corpus,
    )
    from evaluation.metrics import compute_metrics
    from evaluation.harness import supported_failure_types

    taxonomy = load_taxonomy_entries(Path(taxonomy_path))
    incidents = load_corpus(Path(incidents_dir), taxonomy_index=taxonomy)
    pipeline = build_pipeline(Path(rules_config_path), Path(taxonomy_path))
    corpus_result = run_corpus(pipeline, incidents)
    metrics = compute_metrics(corpus_result.results, supported_failure_types(taxonomy))
    return build_baseline_payload(
        corpus_result, metrics, taxonomy, rules_config_path=Path(rules_config_path)
    )


def compare_to_baseline(
    baseline: Mapping[str, object], current: Mapping[str, object]
) -> List[str]:
    problems: List[str] = []
    problems.extend(_compare_engine(baseline, current))
    problems.extend(_compare_incidents(baseline, current))
    problems.extend(_compare_metrics(baseline, current))
    return problems


def assert_matches_baseline(
    baseline: Mapping[str, object], current: Mapping[str, object]
) -> None:
    problems = compare_to_baseline(baseline, current)
    if problems:
        raise RegressionError(problems)


def _compare_engine(
    baseline: Mapping[str, object], current: Mapping[str, object]
) -> List[str]:
    problems: List[str] = []
    old_engine = baseline.get("engine") or {}
    new_engine = current.get("engine") or {}
    for field in (
        "rules_config_id",
        "rules_config_schema_version",
        "supported_failure_types",
        "unsupported_failure_types",
    ):
        if old_engine.get(field) != new_engine.get(field):
            problems.append(
                f"إعدادات المحرك اتغيرت ({field}): {old_engine.get(field)!r} → "
                f"{new_engine.get(field)!r}"
            )
    if baseline.get("corpus_schema_version") != current.get("corpus_schema_version"):
        problems.append(
            "إصدار schema الـcorpus اتغير: "
            f"{baseline.get('corpus_schema_version')!r} → "
            f"{current.get('corpus_schema_version')!r}"
        )
    return problems


def _incidents_by_id(payload: Mapping[str, object]) -> Dict[str, Mapping[str, object]]:
    return {
        record["incident_id"]: record for record in payload.get("incidents", [])  # type: ignore[union-attr]
    }


def _compare_incidents(
    baseline: Mapping[str, object], current: Mapping[str, object]
) -> List[str]:
    problems: List[str] = []
    old_incidents = _incidents_by_id(baseline)
    new_incidents = _incidents_by_id(current)

    for incident_id in sorted(set(new_incidents) - set(old_incidents)):
        problems.append(f"{incident_id}: حادثة جديدة مش موجودة في الـbaseline")
    for incident_id in sorted(set(old_incidents) - set(new_incidents)):
        problems.append(f"{incident_id}: حادثة موجودة في الـbaseline ومش موجودة في التشغيل")

    for incident_id in sorted(set(old_incidents) & set(new_incidents)):
        old = old_incidents[incident_id]
        new = new_incidents[incident_id]
        for field in PER_INCIDENT_FIELDS:
            if old.get(field) != new.get(field):
                problems.append(
                    f"{incident_id}: تغيّر {field} من {old.get(field)!r} "
                    f"إلى {new.get(field)!r}"
                )
        if _canonical(old.get("selected_evidence")) != _canonical(new.get("selected_evidence")):
            problems.append(f"{incident_id}: الأدلة المختارة اتغيرت")
        if _canonical(old.get("top_candidate")) != _canonical(new.get("top_candidate")):
            problems.append(f"{incident_id}: أعلى فرضية (الدرجة أو الأدلة) اتغيرت")
        if _canonical(old.get("key_evidence_missing")) != _canonical(
            new.get("key_evidence_missing")
        ):
            problems.append(f"{incident_id}: الأدلة الأساسية المتوقعة اتغيرت")

    return problems


def _compare_metrics(
    baseline: Mapping[str, object], current: Mapping[str, object]
) -> List[str]:
    old_metrics = _flatten(baseline.get("metrics") or {})
    new_metrics = _flatten(current.get("metrics") or {})

    problems: List[str] = []
    for path in sorted(set(old_metrics) | set(new_metrics)):
        old_value = old_metrics.get(path)
        new_value = new_metrics.get(path)
        if old_value == new_value:
            continue
        problems.append(
            f"المقياس {path}: {old_value!r} → {new_value!r} "
            f"({_direction(path, old_value, new_value)})"
        )
    return problems


def _flatten(value: object, prefix: str = "") -> Dict[str, object]:
    if isinstance(value, Mapping):
        flat: Dict[str, object] = {}
        for key, item in value.items():
            flat.update(_flatten(item, f"{prefix}{key}."))
        return flat
    return {prefix[:-1]: value}


def _direction(path: str, old_value: object, new_value: object) -> str:
    leaf = path.rsplit(".", 1)[-1]
    if not isinstance(old_value, (int, float)) or not isinstance(new_value, (int, float)):
        return "تغيّر"
    if old_value == new_value:
        return "بدون تغيير"
    higher_is_better = leaf in _HIGHER_IS_BETTER_FIELDS or (
        path.startswith("per_type.") and leaf in _HIGHER_IS_BETTER_SUFFIXES
    )
    lower_is_better = leaf in _LOWER_IS_BETTER_FIELDS
    if higher_is_better:
        return "تحسّن" if new_value > old_value else "تراجع"
    if lower_is_better:
        return "تحسّن" if new_value < old_value else "تراجع"
    return "تغيّر"


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="مقارنة نتيجة الـcorpus الحالية بالـbaseline المسجّل."
    )
    parser.add_argument("--baseline-path", default=str(DEFAULT_BASELINE_PATH))
    parser.add_argument("--write-baseline", action="store_true")
    args = parser.parse_args(argv)

    baseline_path = Path(args.baseline_path)
    payload = current_payload()

    if args.write_baseline:
        baseline_path.write_text(serialize_payload(payload), encoding="utf-8")
        print(f"كتبت الـbaseline في {baseline_path}")
        return 0

    baseline = load_baseline(baseline_path)
    problems = compare_to_baseline(baseline, payload)
    if not problems:
        print("مفيش أي فرق عن الـbaseline.")
        return 0

    print(f"فيه {len(problems)} فرق عن الـbaseline:")
    for problem in problems:
        print(f"- {problem}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
