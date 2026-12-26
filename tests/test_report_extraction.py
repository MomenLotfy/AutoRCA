"""
tests/test_report_extraction.py
-----------------------------------------------------------------------------
Every report states what each extractor did, for every outcome - not only when
the decision was an abstention. A failed or cancelled extractor always says the
evidence was not obtained and that this is not evidence of absence.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from engine.decision import Decision
from pipeline import (
    EXTRACTION_CANCELLED,
    EXTRACTION_COMPLETED_WITH_EVIDENCE,
    EXTRACTION_COMPLETED_WITHOUT_EVIDENCE,
    EXTRACTION_FAILED,
    EXTRACTION_SKIPPED,
    AnalysisPipeline,
    PipelineInput,
    PipelineResult,
)
from reporting.incident_report_renderer import IncidentReportRenderer

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_CONFIG_PATH = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

SECRET = "AKIAIOSFODNN7EXAMPLE"

TRACEBACK = """\
Traceback (most recent call last):
  File "app.py", line 42, in <module>
    port = os.environ['PORT']
KeyError: 'PORT'
ERROR:    Application startup failed. Exiting.
"""

GIT_DIFF = """\
diff --git a/.env b/.env
index abc1234..def5678 100644
--- a/.env
+++ b/.env
@@ -1,3 +1,2 @@
 DEBUG=true
-PORT=8000
 SECRET_KEY=xyz
"""

ALL_FIVE = (
    {
        "extractor_id": "TB-ENV",
        "source": "traceback",
        "outcome": EXTRACTION_COMPLETED_WITH_EVIDENCE,
        "observations": 1,
    },
    {
        "extractor_id": "TB-GENERIC",
        "source": "traceback",
        "outcome": EXTRACTION_COMPLETED_WITHOUT_EVIDENCE,
    },
    {
        "extractor_id": "DOCKER-ENV",
        "source": "docker_output",
        "outcome": EXTRACTION_FAILED,
        "error_type": "ValueError",
        "message": f"boom with {SECRET}",
    },
    {
        "extractor_id": "CI-ENV",
        "source": "ci_log",
        "outcome": EXTRACTION_SKIPPED,
    },
    {
        "extractor_id": "GIT-ENV",
        "source": "git_diff",
        "outcome": EXTRACTION_CANCELLED,
    },
)


@pytest.fixture(scope="module")
def diagnosed_result() -> PipelineResult:
    pipeline = AnalysisPipeline.from_config_files(
        rules_config_path=RULES_CONFIG_PATH, taxonomy_path=TAXONOMY_PATH
    )
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR20260101-001",
            sources={"traceback": TRACEBACK, "git_diff": GIT_DIFF},
        )
    )
    assert result.decision.diagnosed, "the fixture needs a diagnosed decision"
    return result


@pytest.fixture(scope="module")
def abstained_result(diagnosed_result) -> PipelineResult:
    decision = Decision(
        status="abstained", reason_code="CONFLICTING_EVIDENCE", detail="no match"
    )
    return dataclasses.replace(diagnosed_result, decision=decision, hypotheses=[])


def _render(result) -> str:
    renderer = IncidentReportRenderer(fix_hints={"FT001": "set the missing variable"})
    return renderer.render(result, commit_sha="a" * 40, confidence=0.55)


def test_section_appears_for_a_diagnosed_report(diagnosed_result):
    report = _render(diagnosed_result)
    assert "Extraction" in report
    # the extraction state comes before the diagnosis it qualifies
    assert report.index("Extraction") < report.index("Root Cause:")


def test_section_appears_for_an_abstained_report(abstained_result):
    assert "Extraction" in _render(abstained_result)


def test_all_five_states_are_rendered_distinctly(diagnosed_result):
    result = dataclasses.replace(diagnosed_result, extraction=ALL_FIVE)
    report = _render(result)

    for extractor_id in ("TB-ENV", "TB-GENERIC", "DOCKER-ENV", "CI-ENV", "GIT-ENV"):
        assert extractor_id in report

    assert "completed with evidence" in report
    assert "completed without evidence" in report
    assert "failed" in report
    assert "skipped" in report
    assert "cancelled or timed out" in report

    # the two not-obtained states say both halves of the claim
    for line in report.splitlines():
        if "failed" in line or "cancelled or timed out" in line:
            assert "not evidence of absence" in line
            assert "evidence not obtained" in line


def test_failed_extractor_message_is_redacted(diagnosed_result):
    result = dataclasses.replace(diagnosed_result, extraction=ALL_FIVE)
    report = _render(result)
    assert SECRET not in report
    assert "ValueError" in report


def test_no_extraction_entries_means_no_section(diagnosed_result):
    result = dataclasses.replace(diagnosed_result, extraction=())
    assert "Extraction" not in _render(result)


def test_section_does_not_disturb_the_rest_of_the_report(diagnosed_result):
    without = _render(dataclasses.replace(diagnosed_result, extraction=()))
    with_section = _render(dataclasses.replace(diagnosed_result, extraction=ALL_FIVE))
    # every line of the original report survives, in order, after the section
    without_lines = [line for line in without.splitlines() if line.strip()]
    with_lines = [line for line in with_section.splitlines() if line.strip()]
    assert with_lines[-len(without_lines):] == without_lines
