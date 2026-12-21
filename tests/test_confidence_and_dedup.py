"""
tests/test_confidence_and_dedup.py
-----------------------------------------------------------------------------
ثلاثة أعطال حقيقية اتكشفت في مراجعة الكود، وكل اختبار هنا يفشل على الكود
القديم وينجح على الإصلاح:

1. نفس الحقيقة كانت تتكرر كأدلة مستقلة (dedup مفقود).
2. عدد الأدلة كان يرفع الثقة إلى 1.0 من حادثة واحدة (بلا سقف للتعزيز).
3. CR005 (تعارض المنفذ) ما كانش له وزن تعزيز، فالدليل الثاني كان يُهمَل.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from config.rules_config import RulesConfig, RulesConfigError
from pipeline import AnalysisPipeline, PipelineInput

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_CONFIG_PATH = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

# Sprint 6: الـfixture بيحمل علامة إنهاء عملية مربوطة بنفس البادئة، لأن
# السياق لازم يتثبت إيجابيًا؛ غياب علامات الاختبار مش دليل إنتاج.
KEY_ERROR_AT_SAME_LINE = """\
api-1  | Traceback (most recent call last):
api-1  |   File "app.py", line 12, in <module>
api-1  |     port = os.environ["PORT"]
api-1  | KeyError: 'PORT'
api-1  | ERROR:    Application startup failed. Exiting.
"""


@pytest.fixture(scope="module")
def pipeline() -> AnalysisPipeline:
    return AnalysisPipeline.from_config_files(
        rules_config_path=RULES_CONFIG_PATH,
        taxonomy_path=TAXONOMY_PATH,
    )


@pytest.fixture(scope="module")
def rules_config() -> dict:
    with RULES_CONFIG_PATH.open(encoding="utf-8") as f:
        return json.load(f)


def get_selected(hypotheses):
    return next((h for h in hypotheses if h.status == "selected"), None)


def test_same_fact_from_two_sources_is_one_evidence(pipeline):
    """نفس الخطأ في نفس الملف والسطر من مصدرين = دليل واحد، لا دليلان."""
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR20261218-901",
            sources={"traceback": KEY_ERROR_AT_SAME_LINE, "docker_output": KEY_ERROR_AT_SAME_LINE},
        )
    )

    assert len(result.observations) == 2
    assert len(result.evidence_list) == 1
    assert set(result.evidence_list[0]["data"]) == {
        "key",
        "lookup_kind",
        "lookup_evidence",
        "context_kind",
    }
    assert result.evidence_list[0]["data"]["key"] == "PORT"


def test_duplicate_evidence_does_not_change_the_score(pipeline):
    """تكرار نفس الدليل لا يضيف وزنًا: النتيجة نفسها بدليل واحد أو بمصدرين."""
    single = pipeline.run(
        PipelineInput(analysis_id="AR20261218-902", sources={"traceback": KEY_ERROR_AT_SAME_LINE})
    )
    duplicated = pipeline.run(
        PipelineInput(
            analysis_id="AR20261218-903",
            sources={"traceback": KEY_ERROR_AT_SAME_LINE, "docker_output": KEY_ERROR_AT_SAME_LINE},
        )
    )

    assert get_selected(single.hypotheses).score == pytest.approx(
        get_selected(duplicated.hypotheses).score, abs=1e-6
    )


def test_confidence_does_not_reach_one_from_many_weak_signals(pipeline, rules_config):
    """
    Sprint 6: أسطر .env المحذوفة مابقتش دليلًا مستقلًا (شرط الأهلية مش متحقق)،
    فالتحقق بقى على أدلة KeyError متعددة من مصادر مختلفة: وزن أساسي واحد +
    سقف التعزيز، مش 1.0.
    """
    traceback_text = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/a.py", line 12, in <module>
api-1  |     port = os.environ["PORT"]
api-1  | KeyError: 'PORT'
api-1  | ERROR:    Application startup failed. Exiting.
"""
    docker_text = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/b.py", line 7, in connect
api-1  |     dsn = os.environ["DATABASE_URL"]
api-1  | KeyError: 'DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""
    ci_text = """\
Run python -m pytest -q
2026-02-03T11:02:44.901Z  =================================== FAILURES ===================================
2026-02-03T11:02:44.901Z  _____________________________ test_key ___________________________________
2026-02-03T11:02:44.901Z  tests/test_config.py:14: in test_key
2026-02-03T11:02:44.901Z      secret = os.environ["SECRET_KEY"]
2026-02-03T11:02:44.901Z  E   KeyError: 'SECRET_KEY'
2026-02-03T11:02:44.901Z  FAILED tests/test_config.py::test_key
2026-02-03T11:02:44.902Z  ============================== 1 failed, 11 passed in 0.58s ==============================
"""
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR20261218-904",
            sources={"traceback": traceback_text, "docker_output": docker_text, "ci_log": ci_text},
        )
    )

    selected = get_selected(result.hypotheses)
    assert selected is not None
    assert len(result.evidence_list) == 3

    base_weight = float(
        rules_config["hypothesis_rules"]["FT001"]["links"][0]["weight"]
    )
    max_corroboration = float(rules_config["corroboration_rules"]["max_total_additional_weight"])

    assert selected.score == pytest.approx(base_weight + max_corroboration, abs=1e-6)
    assert selected.score < 1.0
    assert pipeline.compute_confidence(selected.score) < 1.0


def test_single_weak_signal_stays_below_one(pipeline, rules_config):
    result = pipeline.run(
        PipelineInput(analysis_id="AR20261218-905", sources={"traceback": KEY_ERROR_AT_SAME_LINE})
    )
    selected = get_selected(result.hypotheses)
    assert selected is not None
    assert selected.score == pytest.approx(
        float(rules_config["hypothesis_rules"]["FT001"]["links"][0]["weight"]), abs=1e-6
    )
    assert pipeline.compute_confidence(selected.score) < 1.0


def test_port_conflict_second_evidence_uses_its_configured_weight(pipeline, rules_config):
    """
    CR005 كان ناقصًا من additional_evidence_weight، فالدليل الثاني لتعارض
    المنفذ كان ياخد صفرًا. الآن يأخذ وزنه من الجدول.
    """
    docker_log = (
        "Error: listen EADDRINUSE: address already in use :::8000\n"
        "    at Server.setupListenHandle\n"
        "Error: listen EADDRINUSE: address already in use :::5432\n"
        "    at Server.setupListenHandle\n"
    )
    result = pipeline.run(
        PipelineInput(analysis_id="AR20261218-906", sources={"docker_output": docker_log})
    )

    assert len(result.evidence_list) == 2
    selected = get_selected(result.hypotheses)
    assert selected is not None

    base_weight = float(rules_config["hypothesis_rules"]["FT003"]["links"][0]["weight"])
    cr005_weight = float(
        rules_config["corroboration_rules"]["additional_evidence_weight"]["CR005"]
    )
    assert cr005_weight > 0
    assert selected.score == pytest.approx(base_weight + cr005_weight, abs=1e-6)


def test_every_classification_rule_that_can_corroborate_has_a_weight():
    """
    حارس بنيوي: أي قاعدة تصنيف يمكن أن تنتج دليلًا لفرضية مربوطة لازم يكون
    لها وزن في الجدول — وإلا يعود عطل CR005 بصمت.
    """
    config = RulesConfig.from_file(RULES_CONFIG_PATH)
    weights = config.corroboration_rules["additional_evidence_weight"]

    for rule in config.classification_rules:
        if rule["produces_failure_type_id"] in config.hypothesis_rules:
            assert rule["id"] in weights, f"{rule['id']} بلا وزن تعزيز"


def test_missing_weight_is_rejected_at_load_time():
    with RULES_CONFIG_PATH.open(encoding="utf-8") as f:
        raw = json.load(f)

    broken = copy.deepcopy(raw)
    del broken["corroboration_rules"]["additional_evidence_weight"]["CR005"]

    with pytest.raises(RulesConfigError, match="CR005"):
        RulesConfig.from_dict(broken)


def test_missing_corroboration_cap_is_rejected_at_load_time():
    with RULES_CONFIG_PATH.open(encoding="utf-8") as f:
        raw = json.load(f)

    broken = copy.deepcopy(raw)
    del broken["corroboration_rules"]["max_total_additional_weight"]

    with pytest.raises(RulesConfigError, match="max_total_additional_weight"):
        RulesConfig.from_dict(broken)
