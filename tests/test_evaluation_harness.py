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
# Sprint 6: الحوادث اللي الـtraceback بتاعها بلا دليل سياق إيجابي بقت امتناع،
# فالأدلة المتوقعة فيها مش مستخرجة. ده مقصود (ADR-0014) ومحسوب في الـbaseline.
DOCUMENTED_KEY_EVIDENCE_MISSES = {
    "INC-FT002-05",
    "INC-FT001-01",
    "INC-FT001-04",
    "INC-FT001-05",
    "INC-FT001-06",
    "INC-FT001-07",
    "INC-FT001-08",
}


@pytest.fixture(scope="module")
def corpus_eval():
    return evaluate_corpus()


@pytest.fixture(scope="module")
def incidents():
    return load_corpus(taxonomy_index=load_taxonomy_entries())


def _decision_signature(result) -> Tuple[object, ...]:
    selected = result.selected
    hypotheses = tuple(
        sorted(
            (
                hypothesis.failure_type_id,
                hypothesis.score,
                hypothesis.status,
            )
            for hypothesis in result.hypotheses
        )
    )
    evidence = tuple(
        sorted(
            [
                (
                    item["failure_type_id"],
                    item["classification_rule_id"],
                    item["source"],
                    json.dumps(item["data"], sort_keys=True, ensure_ascii=False),
                )
                for item in result.evidence_list
            ],
            # الأدلة المعاكسة مالهاش failure_type_id، فالمفتاح لازم يتحمل None.
            key=repr,
        )
    )
    return (
        selected.failure_type_id if selected else None,
        selected.score if selected else None,
        selected.status if selected else None,
        hypotheses,
        evidence,
        getattr(getattr(result, "decision", None), "status", None),
        getattr(getattr(result, "decision", None), "reason_code", None),
    )


def test_corpus_runs_through_the_real_pipeline(corpus_eval, incidents):
    corpus_result, metrics, taxonomy = corpus_eval

    assert len(corpus_result.results) == len(incidents)
    assert [result.incident_id for result in corpus_result.results] == [
        incident.incident_id for incident in incidents
    ]
    assert metrics.total_incidents == len(incidents)
    assert supported_failure_types(taxonomy) == ("FT001", "FT002", "FT003", "FT004", "FT005", "FT006", "FT007", "FT008", "FT009", "FT010", "FT011", "FT012", "FT013", "FT014", "FT015")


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
    """الخصيصة تحت الاختبار هي استقلال RuleEngine عن ترتيب الأدلة. بعد Sprint 6
    مفيش حادثة في الـcorpus بتنتج 3 أدلة FT001، فالأدلة بتتبنى صريحة."""
    engine = RuleEngine(RulesConfig.from_file(RULES_CONFIG_PATH))

    evidence = [
        {
            "id": f"E{index}",
            "failure_type_id": "FT001",
            "classification_rule_id": rule_id,
            "data": {"key": f"KEY_{index}"},
            "source": source,
        }
        for index, (rule_id, source) in enumerate(
            (("CR001", "traceback"), ("CR006", "docker_output"), ("CR007", "ci_log")), start=1
        )
    ]
    assert len(evidence) == 3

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

    # Sprint 6: FT001-01 بقت امتناع (مفيش دليل سياق)، فبنقيس على حادثة
    # production لسه متشخّصة.
    assert by_id["INC-FT001-06"].severity == "critical"  # production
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


# =============================================================================
# Sprint 6 — عقد أهلية FT001 على مستوى الـcorpus (ADR-0014)
# =============================================================================

ENV_DIFF_ONLY = """\
diff --git a/.env b/.env
index abc1234..def5678 100644
--- a/.env
+++ b/.env
@@ -1,3 +1,2 @@
 DEBUG=true
-PORT=8000
 SECRET_KEY=xyz
"""


def test_env_diff_alone_cannot_produce_ft001():
    """سطر .env محذوف لوحده مش دليل: مفيش lookup ولا سياق."""
    result = build_pipeline().run(
        PipelineInput(analysis_id="AR20261220-901", sources={"git_diff": ENV_DIFF_ONLY})
    )
    assert result.evidence_list == []
    assert result.selected is None


def test_decoy_01_and_ft001_04_abstain(corpus_eval):
    """الحادثتين اللي كانوا بيتشخّصوا من دليل الـdiff لوحده."""
    corpus_result, _, _ = corpus_eval
    by_id = corpus_result.by_id()

    assert by_id["INC-DECOY-01"].actual_outcome == "abstain"
    assert by_id["INC-FT001-04"].actual_outcome == "abstain"


def test_ft002_and_ft003_are_unchanged(corpus_eval):
    """FT002/FT003 زي ما هم بالحرف — Sprint 6 مش بيلمسهم."""
    corpus_result, _, _ = corpus_eval
    by_id = corpus_result.by_id()

    expected = {
        "INC-FT002-01": ("FT002", 0.55),
        "INC-FT002-02": ("FT002", 0.55),
        "INC-FT002-03": ("FT002", 0.55),
        "INC-FT002-04": ("FT002", 0.90),
        "INC-FT002-05": (None, None),
        "INC-FT002-06": ("FT002", 0.90),
        "INC-FT003-01": ("FT003", 0.60),
        "INC-FT003-02": ("FT003", 0.60),
        "INC-FT003-03": ("FT003", 0.60),
        "INC-FT003-04": ("FT003", 0.95),
    }
    for incident_id, (failure_type_id, confidence) in expected.items():
        result = by_id[incident_id]
        assert result.actual_failure_type_id == failure_type_id, incident_id
        assert result.confidence == confidence, incident_id
