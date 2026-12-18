"""اختبارات الـharness: تشغيل حقيقي، حتمية، وثبات ترتيب الأدلة والمصادر."""
from __future__ import annotations

import ast
import itertools
import json
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from config.rules_config import RulesConfig
from engine.rule_engine import RuleEngine
from evaluation.corpus import load_corpus
from evaluation.harness import (
    RULES_CONFIG_PATH,
    TAXONOMY_PATH,
    build_baseline_payload,
    build_pipeline,
    evaluate_corpus,
    evaluate_incident,
    load_taxonomy_entries,
    run_corpus,
    serialize_payload,
    supported_failure_types,
)
from pipeline import PipelineInput

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MAX_CORPUS_DURATION_MS = 5000
ALLOWED_IMPORT_ROOTS = {
    "__future__",
    "argparse",
    "dataclasses",
    "json",
    "pathlib",
    "re",
    "time",
    "typing",
    "yaml",
    "config",
    "engine",
    "evaluation",
    "extractors",
    "pipeline",
}
DOCUMENTED_KEY_EVIDENCE_MISSES = {"INC-FT001-01", "INC-FT002-05"}


@pytest.fixture(scope="module")
def corpus_eval():
    return evaluate_corpus()


@pytest.fixture(scope="module")
def incidents():
    return load_corpus(taxonomy_index=load_taxonomy_entries())


def _decision_signature(result) -> Tuple[object, ...]:
    selected = result.selected
    return (
        selected.failure_type_id if selected else None,
        selected.score if selected else None,
        selected.status if selected else None,
        tuple(
            sorted(
                (
                    hypothesis.failure_type_id,
                    hypothesis.score,
                    hypothesis.status,
                )
                for hypothesis in result.hypotheses
            )
        ),
        tuple(
            sorted(
                (
                    evidence["failure_type_id"],
                    evidence["classification_rule_id"],
                    evidence["source"],
                    json.dumps(evidence["data"], sort_keys=True, ensure_ascii=False),
                )
                for evidence in result.evidence_list
            )
        ),
    )


def test_corpus_runs_through_the_real_pipeline(corpus_eval, incidents):
    corpus_result, metrics, taxonomy = corpus_eval

    assert len(corpus_result.results) == len(incidents)
    assert [result.incident_id for result in corpus_result.results] == [
        incident.incident_id for incident in incidents
    ]
    assert metrics.total_incidents == len(incidents)
    assert supported_failure_types(taxonomy) == ("FT001", "FT002", "FT003")


def test_every_result_has_the_required_baseline_fields(corpus_eval):
    corpus_result, _, _ = corpus_eval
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
        "severity",
        "top_candidate",
        "key_evidence_missing",
    }

    for result in corpus_result.results:
        payload = result.to_dict()
        assert required.issubset(payload)
        assert payload["explanation"]
        assert payload["actual_outcome"] in ("diagnose", "abstain")
        assert (payload["actual_failure_type_id"] is None) == (
            payload["actual_outcome"] == "abstain"
        )
        if payload["confidence"] is not None:
            assert round(float(payload["confidence"]), 2) == float(payload["confidence"])


def test_two_consecutive_runs_are_byte_identical(corpus_eval):
    first_result, first_metrics, taxonomy = corpus_eval
    second_result, second_metrics, _ = evaluate_corpus()

    first = serialize_payload(
        build_baseline_payload(first_result, first_metrics, taxonomy)
    )
    second = serialize_payload(
        build_baseline_payload(second_result, second_metrics, taxonomy)
    )

    assert first == second


def test_baseline_payload_has_no_wall_clock_fields(corpus_eval):
    corpus_result, metrics, taxonomy = corpus_eval
    text = serialize_payload(build_baseline_payload(corpus_result, metrics, taxonomy))

    assert "extracted_at" not in text
    assert "duration_ms" not in text
    assert "20" + "26-" not in text  # مفيش تواريخ وقت تشغيل


def test_corpus_runs_within_the_agreed_time_limit(corpus_eval):
    corpus_result, _, _ = corpus_eval

    assert corpus_result.duration_ms < MAX_CORPUS_DURATION_MS


def test_sources_key_order_does_not_change_the_decision(incidents):
    pipeline = build_pipeline()

    for incident in incidents:
        signatures = set()
        for permutation in itertools.permutations(sorted(incident.sources)):
            sources = {name: incident.sources[name] for name in permutation}
            result = pipeline.run(
                PipelineInput(analysis_id=incident.incident_id, sources=sources)
            )
            signatures.add(_decision_signature(result))
        assert len(signatures) == 1, f"ترتيب المصادر غيّر القرار في {incident.incident_id}"


def test_evidence_list_order_does_not_change_the_decision(incidents):
    engine = RuleEngine(RulesConfig.from_file(RULES_CONFIG_PATH))
    pipeline = build_pipeline()

    multi_evidence = []
    for incident in incidents:
        sources = {name: incident.sources[name] for name in sorted(incident.sources)}
        result = pipeline.run(
            PipelineInput(analysis_id=incident.incident_id, sources=sources)
        )
        if len(result.evidence_list) >= 2:
            multi_evidence.append((incident.incident_id, result.evidence_list))

    assert multi_evidence, "الـcorpus مفيهوش حادثة بأدلة متعددة، فالاختبار مش بيقيس حاجة"

    for incident_id, evidence_list in multi_evidence:
        signatures = set()
        for permutation in itertools.permutations(evidence_list):
            renumbered = [
                {**evidence, "id": f"E{index}"}
                for index, evidence in enumerate(permutation, start=1)
            ]
            hypotheses = engine.build_hypotheses(incident_id, renumbered)
            signatures.add(
                tuple(
                    sorted(
                        (hypothesis.failure_type_id, hypothesis.score, hypothesis.status)
                        for hypothesis in hypotheses
                    )
                )
            )
        assert len(signatures) == 1, f"ترتيب الأدلة غيّر القرار في {incident_id}"


def test_six_permutations_of_three_evidence_keep_the_same_decision(incidents):
    engine = RuleEngine(RulesConfig.from_file(RULES_CONFIG_PATH))
    pipeline = build_pipeline()
    by_id = {incident.incident_id: incident for incident in incidents}

    evidence: List[dict] = []
    for incident_id in ("INC-FT001-04", "INC-FT001-06"):
        incident = by_id[incident_id]
        sources = {name: incident.sources[name] for name in sorted(incident.sources)}
        result = pipeline.run(
            PipelineInput(analysis_id=incident.incident_id, sources=sources)
        )
        evidence.extend(result.evidence_list)

    assert len(evidence) >= 3
    signatures = set()
    for permutation in itertools.permutations(evidence[:3]):
        renumbered = [
            {**item, "id": f"E{index}"}
            for index, item in enumerate(permutation, start=1)
        ]
        hypotheses = engine.build_hypotheses("PERMUTATION-CHECK", renumbered)
        signatures.add(
            tuple(
                sorted(
                    (hypothesis.failure_type_id, hypothesis.score, hypothesis.status)
                    for hypothesis in hypotheses
                )
            )
        )

    assert signatures == {((("FT001"), 0.9, "selected"),)}


def test_key_evidence_is_extracted_except_documented_cases(corpus_eval):
    corpus_result, _, _ = corpus_eval
    missing = {
        result.incident_id
        for result in corpus_result.results
        if result.key_evidence_missing
    }

    assert missing == DOCUMENTED_KEY_EVIDENCE_MISSES


def test_severity_uses_the_incident_environment(corpus_eval):
    corpus_result, _, _ = corpus_eval
    by_id = corpus_result.by_id()

    assert by_id["INC-FT001-01"].severity == "critical"  # production
    assert by_id["INC-FT001-03"].severity == "low"  # local
    assert by_id["INC-FT003-02"].severity == "medium"  # staging


def test_harness_does_not_import_network_or_llm_modules():
    for module_name in ("harness.py", "metrics.py", "corpus.py"):
        source = (PROJECT_ROOT / "evaluation" / module_name).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                root = name.split(".")[0]
                assert root in ALLOWED_IMPORT_ROOTS, f"{module_name} بيستورد '{name}'"


def test_evaluate_incident_matches_run_corpus_for_one_incident(incidents):
    pipeline = build_pipeline()
    incident = incidents[0]

    single = evaluate_incident(pipeline, incident)
    batch = run_corpus(pipeline, [incident])

    assert single.to_dict() == batch.results[0].to_dict()
