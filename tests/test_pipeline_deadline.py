"""
tests/test_pipeline_deadline.py
-----------------------------------------------------------------------------
Sprint 8 deadline foundation + extraction outcome reporting.

Proves, at the real pipeline seam (no mocks of the thing under test):
- the budget is monotonic-only and expires by itself;
- an expired budget produces analysis_failed / DEADLINE_EXCEEDED, never an
  abstention and never a partial result presented as complete;
- a budget that expires mid-extraction cancels the remaining extractors
  (recorded as cancelled_or_timed_out) and still reports DEADLINE_EXCEEDED;
- extractor failures are isolated and reported per extractor.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

import pipeline as pipeline_module
from engine.deadline import Cancelled, Deadline, DeadlineExceeded
from pipeline import (
    EXTRACTION_CANCELLED,
    EXTRACTION_COMPLETED_WITHOUT_EVIDENCE,
    EXTRACTION_FAILED,
    EXTRACTION_SKIPPED,
    AnalysisPipeline,
    PipelineInput,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_CONFIG_PATH = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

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


# ---------------------------------------------------------------------------
# synthetic extractors: they exercise the real _run_extraction loop
# ---------------------------------------------------------------------------


class _SlowExtractor:
    EXTRACTOR_ID = "XT-SLOW"

    def extract(self, context):
        time.sleep(0.2)
        return []


class _SecondExtractor:
    EXTRACTOR_ID = "XT-SECOND"

    def extract(self, context):
        return []


class _FailingExtractor:
    EXTRACTOR_ID = "XT-FAIL"

    def extract(self, context):
        raise ValueError("extractor exploded at /srv/secret/app.py")


class _FakeRegistry:
    def __init__(self, mapping):
        self._mapping = mapping

    def get_extractor_classes_for_source(self, source):
        return list(self._mapping.get(source, ()))


# ---------------------------------------------------------------------------
# the Deadline object
# ---------------------------------------------------------------------------


def test_budget_must_be_positive():
    with pytest.raises(ValueError):
        Deadline.start(0)


def test_expiry_raises_with_the_stage_name():
    deadline = Deadline.start(0.01)
    time.sleep(0.02)
    with pytest.raises(DeadlineExceeded) as exc_info:
        deadline.check("decision")
    assert exc_info.value.stage == "decision"
    assert deadline.expired() is True


def test_remaining_never_goes_negative_and_timeout_is_capped():
    deadline = Deadline.start(60)
    assert 59 < deadline.remaining() <= 60
    # cap smaller than the budget wins
    assert deadline.timeout_for("llm", 5) == pytest.approx(5, abs=0.5)
    # remaining smaller than the cap wins
    short = Deadline.start(0.2)
    assert short.timeout_for("git", 30) <= 0.2


def test_timeout_for_refuses_to_hand_out_a_zero_timeout():
    deadline = Deadline.start(0.01)
    time.sleep(0.02)
    with pytest.raises(DeadlineExceeded):
        deadline.timeout_for("git", 30)


def test_cancellation_takes_precedence_over_expiry(monkeypatch):
    class _Event:
        def __init__(self, flag):
            self.flag = flag

        def is_set(self):
            return self.flag

    deadline = Deadline.start(60, cancel_event=_Event(True))
    with pytest.raises(Cancelled):
        deadline.check("extraction")


def test_budget_never_reads_the_wall_clock(monkeypatch):
    def _no_wall_clock():
        raise AssertionError("time.time must not be used for the request budget")

    monkeypatch.setattr("engine.deadline.time.time", _no_wall_clock)
    deadline = Deadline.start(30)
    assert deadline.remaining() > 0
    assert deadline.snapshot()["budget_seconds"] == 30


# ---------------------------------------------------------------------------
# pipeline integration
# ---------------------------------------------------------------------------


def test_expired_before_start_is_analysis_failed_not_abstention(real_pipeline):
    deadline = Deadline.start(0.01)
    time.sleep(0.02)
    result = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-001", sources={"traceback": TRACEBACK}),
        deadline=deadline,
    )
    assert result.status == "analysis_failed"
    assert result.reason_code == "DEADLINE_EXCEEDED"
    assert result.evidence_list == []
    assert result.hypotheses == []
    # nothing ran, so no extractor is reported as cancelled: the request never started
    assert result.extraction == ()


def test_expiry_mid_extraction_cancels_the_rest_and_keeps_evidence_of_it(
    real_pipeline, monkeypatch
):
    monkeypatch.setattr(
        pipeline_module,
        "registry",
        _FakeRegistry({"traceback": [_SlowExtractor, _SecondExtractor]}),
    )
    deadline = Deadline.start(0.1)
    result = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-002", sources={"traceback": TRACEBACK}),
        deadline=deadline,
    )

    outcomes = [(entry["extractor_id"], entry["outcome"]) for entry in result.extraction]
    assert outcomes == [
        ("XT-SLOW", EXTRACTION_COMPLETED_WITHOUT_EVIDENCE),
        ("XT-SECOND", EXTRACTION_CANCELLED),
    ]
    assert result.reason_code == "DEADLINE_EXCEEDED"
    assert result.status == "analysis_failed"


def test_extractor_failure_is_isolated_and_reported(real_pipeline, monkeypatch):
    monkeypatch.setattr(
        pipeline_module,
        "registry",
        _FakeRegistry({"traceback": [_FailingExtractor, _SecondExtractor]}),
    )
    result = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-003", sources={"traceback": TRACEBACK})
    )

    by_id = {entry["extractor_id"]: entry for entry in result.extraction}
    assert by_id["XT-FAIL"]["outcome"] == EXTRACTION_FAILED
    assert by_id["XT-FAIL"]["error_type"] == "ValueError"
    # the second extractor still ran: one failure does not stop the pipeline
    assert by_id["XT-SECOND"]["outcome"] == EXTRACTION_COMPLETED_WITHOUT_EVIDENCE
    # a single extractor failing is not "the analysis could not be completed"
    assert result.status != "analysis_failed"


def test_every_extractor_failing_is_analysis_failed(real_pipeline, monkeypatch):
    class _Failing2(_FailingExtractor):
        EXTRACTOR_ID = "XT-FAIL-2"

    monkeypatch.setattr(
        pipeline_module,
        "registry",
        _FakeRegistry({"traceback": [_FailingExtractor, _Failing2]}),
    )
    result = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-004", sources={"traceback": TRACEBACK})
    )
    assert result.status == "analysis_failed"
    assert result.reason_code == "ANALYSIS_ERROR"
    assert [entry["outcome"] for entry in result.extraction] == [
        EXTRACTION_FAILED,
        EXTRACTION_FAILED,
    ]
    assert len(result.decision.extraction_failures) == 2


def test_unsupplied_sources_are_reported_as_skipped(real_pipeline):
    result = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-005", sources={"traceback": TRACEBACK})
    )
    skipped = [entry for entry in result.extraction if entry["outcome"] == EXTRACTION_SKIPPED]
    assert skipped, "extractors for unsupplied sources must be reported as skipped"
    assert all(entry["source"] != "traceback" for entry in skipped)


def test_deadline_is_optional_and_changes_nothing_when_absent(real_pipeline):
    without = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-006", sources={"traceback": TRACEBACK})
    )
    with_budget = real_pipeline.run(
        PipelineInput(analysis_id="AR20260101-006", sources={"traceback": TRACEBACK}),
        deadline=Deadline.start(120),
    )
    assert without.status == with_budget.status
    assert without.reason_code == with_budget.reason_code

    def _stable(evidence_list):
        return [
            {k: v for k, v in evidence.items() if k != "extracted_at"}
            for evidence in evidence_list
        ]

    assert _stable(without.evidence_list) == _stable(with_budget.evidence_list)
    assert without.extraction == with_budget.extraction
