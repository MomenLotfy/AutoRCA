"""Harness حتمي بيشغّل الـcorpus على الـpipeline الحقيقي ويجمع النتيجة.

قواعد التصميم:
- كل حادثة بتعدي على ``AnalysisPipeline.run`` نفسه. مفيش mock للـpipeline،
  ومفيش شبكة، ومفيش LLM، ومفيش git.
- ترتيب المصادر ثابت (مرتب بالاسم) عشان ترتيب الـobservations وترتيب
  معرفات الأدلة يبقى ثابت بين تشغيلين.
- ``extracted_at`` بيتشال من تسجيل الأدلة، لأنه وقت حقيقي بيتغير كل تشغيل.
- مفيش أي تعديل على منطق القرار: الأوزان والعتبات وقواعد التصنيف زي ما هي.
"""
from __future__ import annotations

import argparse
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import yaml

from evaluation.corpus import CORPUS_SCHEMA_VERSION, INCIDENTS_DIR, Incident, load_corpus
from evaluation.metrics import (
    CLASSIFICATION_CORRECT_ABSTENTION,
    CLASSIFICATION_CORRECT_DIAGNOSIS,
    CLASSIFICATION_FALSE_DIAGNOSIS,
    CLASSIFICATION_INCORRECT_ABSTENTION,
    CLASSIFICATION_WRONG_TYPE,
    Metrics,
    compute_metrics,
)
from pipeline import AnalysisPipeline, PipelineInput, PipelineResult

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_CONFIG_PATH = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"
DEFAULT_BASELINE_PATH = Path(__file__).resolve().parent / "baseline.json"

BASELINE_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class IncidentResult:
    incident_id: str
    environment: str
    tags: Tuple[str, ...]
    expected_outcome: str
    expected_failure_type_id: Optional[str]
    expected_root_cause_label: Optional[str]
    actual_outcome: str
    actual_failure_type_id: Optional[str]
    actual_root_cause_label: Optional[str]
    confidence: Optional[float]
    status: Optional[str]
    severity: Optional[str]
    selected_evidence: Tuple[Mapping[str, object], ...]
    top_candidate: Optional[Mapping[str, object]]
    classification: str
    explanation: str
    key_evidence_missing: Tuple[Mapping[str, object], ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "incident_id": self.incident_id,
            "environment": self.environment,
            "tags": list(self.tags),
            "expected_outcome": self.expected_outcome,
            "expected_failure_type_id": self.expected_failure_type_id,
            "expected_root_cause_label": self.expected_root_cause_label,
            "actual_outcome": self.actual_outcome,
            "actual_failure_type_id": self.actual_failure_type_id,
            "actual_root_cause_label": self.actual_root_cause_label,
            "confidence": self.confidence,
            "status": self.status,
            "severity": self.severity,
            "selected_evidence": [dict(entry) for entry in self.selected_evidence],
            "top_candidate": dict(self.top_candidate) if self.top_candidate else None,
            "classification": self.classification,
            "explanation": self.explanation,
            "key_evidence_missing": [dict(entry) for entry in self.key_evidence_missing],
        }


@dataclass(frozen=True)
class CorpusResult:
    results: Tuple[IncidentResult, ...]
    duration_ms: float

    def by_id(self) -> Dict[str, IncidentResult]:
        return {result.incident_id: result for result in self.results}


def load_taxonomy_entries(taxonomy_path: Path = TAXONOMY_PATH) -> Dict[str, dict]:
    with Path(taxonomy_path).open(encoding="utf-8") as handle:
        taxonomy = yaml.safe_load(handle)
    return {entry["id"]: entry for entry in taxonomy["failure_types"]}


def supported_failure_types(taxonomy: Mapping[str, dict]) -> Tuple[str, ...]:
    return tuple(
        sorted(
            failure_type_id
            for failure_type_id, entry in taxonomy.items()
            if entry.get("status") == "implemented"
        )
    )


def build_pipeline(
    rules_config_path: Path = RULES_CONFIG_PATH,
    taxonomy_path: Path = TAXONOMY_PATH,
) -> AnalysisPipeline:
    return AnalysisPipeline.from_config_files(
        Path(rules_config_path), Path(taxonomy_path)
    )


def evaluate_incident(pipeline: AnalysisPipeline, incident: Incident) -> IncidentResult:
    """بيشغّل حادثة واحدة على الـpipeline الحقيقي ويسجّل النتيجة بشكل حتمي."""
    sources = {name: incident.sources[name] for name in sorted(incident.sources)}
    result = pipeline.run(
        PipelineInput(analysis_id=incident.incident_id, sources=sources)
    )

    selected = result.selected
    top = result.hypotheses[0] if result.hypotheses else None
    evidence_by_id = {evidence["id"]: evidence for evidence in result.evidence_list}

    actual_failure_type_id = selected.failure_type_id if selected else None
    actual_root_cause_label = selected.label if selected else None
    confidence = (
        pipeline.compute_confidence(selected.score) if selected is not None else None
    )
    severity = (
        pipeline.resolve_severity(
            actual_failure_type_id, {"environment": incident.environment}
        )
        if actual_failure_type_id is not None
        else None
    )

    selected_evidence = _evidence_of(selected, evidence_by_id) if selected else ()
    top_candidate = _top_candidate(pipeline, top, evidence_by_id)

    key_evidence_missing = _missing_key_evidence(incident, result)
    classification = _classify(incident, selected)
    explanation = _explain(
        incident=incident,
        selected=selected,
        top=top,
        result=result,
        classification=classification,
        confidence=confidence,
    )

    return IncidentResult(
        incident_id=incident.incident_id,
        environment=incident.environment,
        tags=incident.tags,
        expected_outcome=incident.expected.outcome,
        expected_failure_type_id=incident.expected.failure_type_id,
        expected_root_cause_label=incident.expected.root_cause_label,
        actual_outcome="diagnose" if actual_failure_type_id else "abstain",
        actual_failure_type_id=actual_failure_type_id,
        actual_root_cause_label=actual_root_cause_label,
        confidence=confidence,
        status=selected.status if selected else None,
        severity=severity,
        selected_evidence=selected_evidence,
        top_candidate=top_candidate,
        classification=classification,
        explanation=explanation,
        key_evidence_missing=key_evidence_missing,
    )


def run_corpus(
    pipeline: AnalysisPipeline, incidents: Sequence[Incident]
) -> CorpusResult:
    start = time.perf_counter()
    results = tuple(evaluate_incident(pipeline, incident) for incident in incidents)
    duration_ms = round((time.perf_counter() - start) * 1000, 3)
    return CorpusResult(results=results, duration_ms=duration_ms)


def evaluate_corpus(
    rules_config_path: Path = RULES_CONFIG_PATH,
    taxonomy_path: Path = TAXONOMY_PATH,
    incidents_dir: Path = INCIDENTS_DIR,
) -> Tuple[CorpusResult, Metrics, Dict[str, dict]]:
    """بيحمّل الـcorpus، بيشغّله على pipeline حقيقي، ويرجّع النتايج والمقاييس."""
    taxonomy = load_taxonomy_entries(taxonomy_path)
    incidents = load_corpus(incidents_dir, taxonomy_index=taxonomy)
    pipeline = build_pipeline(rules_config_path, taxonomy_path)
    corpus_result = run_corpus(pipeline, incidents)
    metrics = compute_metrics(
        corpus_result.results, supported_failure_types(taxonomy)
    )
    return corpus_result, metrics, taxonomy


def build_baseline_payload(
    corpus_result: CorpusResult,
    metrics: Metrics,
    taxonomy: Mapping[str, dict],
    rules_config_path: Path = RULES_CONFIG_PATH,
) -> Dict[str, object]:
    """الـpayload اللي بيتكتب في baseline.json: مقاييس + سجل لكل حادثة."""
    rules_config = json.loads(Path(rules_config_path).read_text(encoding="utf-8"))
    ordered = sorted(corpus_result.results, key=lambda result: result.incident_id)

    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "corpus_schema_version": CORPUS_SCHEMA_VERSION,
        "engine": {
            "rules_config_id": rules_config.get("config_id"),
            "rules_config_schema_version": rules_config.get("schema_version"),
            "supported_failure_types": list(supported_failure_types(taxonomy)),
            "unsupported_failure_types": sorted(
                failure_type_id
                for failure_type_id, entry in taxonomy.items()
                if entry.get("status") != "implemented"
            ),
        },
        "corpus": {
            "incidents": len(ordered),
            "expected_diagnose": metrics.expected_diagnose,
            "expected_abstain": metrics.expected_abstain,
        },
        "metrics": metrics.to_dict(),
        "incidents": [result.to_dict() for result in ordered],
    }


def serialize_payload(payload: Mapping[str, object]) -> str:
    """JSON حتمي: مفاتيح مرتبة، سطر جديد في الآخر، UTF-8 من غير هروب."""
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _natural_evidence_key(evidence_id: str) -> Tuple[int, str]:
    digits = "".join(character for character in evidence_id if character.isdigit())
    return (int(digits) if digits else 0, evidence_id)


def _evidence_projection(evidence: Mapping[str, object]) -> Dict[str, object]:
    """تسجيل ثابت للدليل: من غير extracted_at (وقت حقيقي بيتغير كل تشغيل)."""
    return {
        "evidence_id": evidence["id"],
        "failure_type_id": evidence["failure_type_id"],
        "classification_rule_id": evidence["classification_rule_id"],
        "source": evidence["source"],
        "data": evidence["data"],
        "raw_reference": evidence["raw_reference"],
    }


def _evidence_of(
    hypothesis, evidence_by_id: Mapping[str, Mapping[str, object]]
) -> Tuple[Mapping[str, object], ...]:
    evidence_ids = sorted(
        (link.evidence_id for link in hypothesis.links), key=_natural_evidence_key
    )
    return tuple(_evidence_projection(evidence_by_id[evidence_id]) for evidence_id in evidence_ids)


def _top_candidate(
    pipeline: AnalysisPipeline, top, evidence_by_id: Mapping[str, Mapping[str, object]]
) -> Optional[Dict[str, object]]:
    if top is None:
        return None
    return {
        "failure_type_id": top.failure_type_id,
        "score": round(float(top.score), 4),
        "confidence": pipeline.compute_confidence(top.score),
        "status": top.status,
        "evidence": [dict(entry) for entry in _evidence_of(top, evidence_by_id)],
    }


def _missing_key_evidence(
    incident: Incident, result: PipelineResult
) -> Tuple[Mapping[str, object], ...]:
    """الأدلة المتوقعة اللي اتقالت في الـcorpus ومالهاش أثر في المخرجات."""
    evidence_observation_ids = {
        evidence["observation_id"] for evidence in result.evidence_list
    }
    missing: List[Mapping[str, object]] = []
    for entry in incident.expected.key_evidence:
        matched = any(
            _observation_matches(observation, entry)
            and observation.id in evidence_observation_ids
            for observation in result.observations
        )
        if not matched:
            missing.append(dict(entry))
    return tuple(missing)


def _observation_matches(observation, entry: Mapping[str, object]) -> bool:
    if observation.source != entry["source"]:
        return False
    if "kind" in entry and observation.kind != entry["kind"]:
        return False
    if "file" in entry and observation.location.file != entry["file"]:
        return False
    if "line" in entry and observation.location.line != entry["line"]:
        return False
    return True


def _classify(incident: Incident, selected) -> str:
    if incident.expected.outcome == "diagnose":
        if selected is None:
            return CLASSIFICATION_INCORRECT_ABSTENTION
        if selected.failure_type_id != incident.expected.failure_type_id:
            return CLASSIFICATION_WRONG_TYPE
        expected_label = incident.expected.root_cause_label
        if expected_label is not None and selected.label != expected_label:
            return CLASSIFICATION_WRONG_TYPE
        return CLASSIFICATION_CORRECT_DIAGNOSIS
    return (
        CLASSIFICATION_CORRECT_ABSTENTION
        if selected is None
        else CLASSIFICATION_FALSE_DIAGNOSIS
    )


def _format_confidence(confidence: Optional[float]) -> str:
    return "-" if confidence is None else f"{confidence:.2f}"


def _explain(
    *,
    incident: Incident,
    selected,
    top,
    result: PipelineResult,
    classification: str,
    confidence: Optional[float],
) -> str:
    expected = incident.expected
    if classification == CLASSIFICATION_CORRECT_DIAGNOSIS:
        return (
            f"النظام اختار {selected.failure_type_id} ({selected.label}) "
            f"بثقة {_format_confidence(confidence)}، مطابق للـground truth."
        )

    if classification == CLASSIFICATION_FALSE_DIAGNOSIS:
        return (
            f"متوقع امتناع والنظام اختار {selected.failure_type_id} "
            f"بثقة {_format_confidence(confidence)} من "
            f"{len(selected.links)} دليل."
        )

    if classification == CLASSIFICATION_WRONG_TYPE:
        expected_hypothesis = next(
            (
                hypothesis
                for hypothesis in result.hypotheses
                if hypothesis.failure_type_id == expected.failure_type_id
            ),
            None,
        )
        detail = ""
        if expected_hypothesis is not None:
            detail = (
                f" والنوع المتوقع {expected.failure_type_id} كانت درجته "
                f"{expected_hypothesis.score:.2f} وحالته {expected_hypothesis.status}"
            )
        return (
            f"متوقع {expected.failure_type_id} والنظام اختار "
            f"{selected.failure_type_id} بثقة {_format_confidence(confidence)}{detail}."
        )

    if classification == CLASSIFICATION_INCORRECT_ABSTENTION:
        if top is None:
            return (
                f"متوقع {expected.failure_type_id} والنظام امتنع: مفيش أي دليل "
                "اتستخرج من المصادر، فمفيش فرضيات أصلًا."
            )
        return (
            f"متوقع {expected.failure_type_id} والنظام امتنع: أعلى فرضية "
            f"{top.failure_type_id} بدرجة {top.score:.2f} وحالتها {top.status}."
        )

    # امتناع صح
    if top is None:
        return "امتناع كما هو متوقع: مفيش أي دليل اتستخرج من المصادر."
    return (
        "امتناع كما هو متوقع: أعلى فرضية "
        f"{top.failure_type_id} بدرجة {top.score:.2f} وحالتها {top.status}، "
        "فمفيش اختيار."
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="تشغيل corpus التقييم على الـpipeline الحقيقي."
    )
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="كتابة baseline.json بدل طباعة الـpayload على الشاشة.",
    )
    parser.add_argument(
        "--baseline-path",
        default=str(DEFAULT_BASELINE_PATH),
        help="مسار ملف الـbaseline.",
    )
    args = parser.parse_args(argv)

    corpus_result, metrics, taxonomy = evaluate_corpus()
    payload = build_baseline_payload(corpus_result, metrics, taxonomy)
    text = serialize_payload(payload)

    if args.write_baseline:
        Path(args.baseline_path).write_text(text, encoding="utf-8")
        print(f"كتبت الـbaseline في {args.baseline_path}")
        print(f"مدة التشغيل: {corpus_result.duration_ms} ms")
    else:
        print(text)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
