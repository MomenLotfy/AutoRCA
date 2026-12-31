"""FT006: automated tests failed (pytest), and nothing more is claimed.

Diagnoses only a pytest run whose tail proves failures: the last
meaningful line is the pytest summary (``N failed, M passed in Xs``,
with the usual ``===`` framing) with N >= 1, exactly N ``FAILED
<nodeid>`` short-summary lines with distinct nodeids, no collection
error, and no setup/teardown errors in the summary counts. The
diagnosis claims only "tests failed"; why a test failed (a logic
assertion such as 500 vs 201) has no deterministic root cause in the
output, and the report wording must say so.

Abstains on: a passing run (including one containing an expected
exception, the DECOY-02 shape: summary shows 0 failed), a collection
error (``ERROR collecting`` / interrupted collection: that is an
import/collection problem, not a test failure, and maps to FT002/FT004
only if that evidence independently meets its own standard), a mixed
failure+error summary (errors are not test failures), truncated
output with FAILED lines but no summary, a summary with no FAILED
line, FAILED-line count inconsistent with the summary count, two
summaries (two runs concatenated), and xfail/xpass-only runs.

Source: ``test_output`` only (raw pytest text). A pytest failure
inside a ci_log keeps its cause diagnosis (e.g. FT001); the symptom
never competes with the cause in the same source. (Same tail
standard after stripping CI timestamps and Actions housekeeping, so a
pytest step inside a CI log diagnoses the same way). Plain pytest
text only; JUnit XML is deliberately not parsed in this wave.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from extractors.base import BaseExtractor, Location, Observation
from extractors.registry import ExtractorMetadata, registry

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_CI_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+")
# Lines GitHub Actions appends after a failed step; not app output.
_CI_TAIL = re.compile(
    r"^((?:##\[error\]|Error: )Process completed with exit code \d+\.|"
    r"##\[(group|endgroup|warning)\].*|"
    r"Cleaning up orphan processes.*|Terminate orphan process.*)$"
)
# Final pytest summary, with or without the === framing:
# "===== 1 failed, 6 passed in 0.82s =====" / "1 failed in 0.10s".
_SUMMARY = re.compile(
    r"^(?:=+\s*)?(?P<body>\d+ [a-z]+(?:, \d+ [a-z]+)*) in "
    r"\d+(?:\.\d+)?s(?:\s*=+)?$"
)
_COUNT = re.compile(r"^(\d+) ([a-z]+)$")
_KNOWN_COUNTS = {
    "failed", "passed", "skipped", "xfailed", "xpassed",
    "deselected", "error", "errors", "warning", "warnings",
}
_FAILED_LINE = re.compile(r"^FAILED\s+(?P<rest>.+)$")
_COLLECTION_ERROR = re.compile(
    r"^(ERROR collecting\b|.*Interrupted: \d+ errors? during collection.*)$"
)
_ERROR_LINE = re.compile(r"^ERROR (at (setup|teardown) of\b|collecting\b)")


def _meaningful_lines(raw: str, source: str) -> List[str]:
    lines = []
    for line in raw.splitlines():
        line = _ANSI.sub("", line.lstrip("\ufeff"))
        if source == "ci_log":
            line = _CI_TIMESTAMP.sub("", line)
        lines.append(line.rstrip())
    while lines and not lines[-1].strip():
        lines.pop()
    if source == "ci_log":
        while lines and _CI_TAIL.match(lines[-1].strip()):
            lines.pop()
        while lines and not lines[-1].strip():
            lines.pop()
    return lines


def _parse_counts(body: str) -> Optional[Dict[str, int]]:
    counts: Dict[str, int] = {}
    for segment in body.split(", "):
        match = _COUNT.match(segment.strip())
        if not match or match.group(2) not in _KNOWN_COUNTS:
            return None
        word = match.group(2)
        if word in counts:
            return None
        counts[word] = int(match.group(1))
    return counts


class _TestFailureBase(BaseExtractor):
    SOURCE = ""

    def extract(self, context) -> List[Observation]:
        lines = _meaningful_lines(context.raw_content or "", self.SOURCE)
        if not lines:
            return []
        stripped = [ln.strip() for ln in lines]
        if any(_COLLECTION_ERROR.match(ln) for ln in stripped):
            return []
        if any(_ERROR_LINE.match(ln) for ln in stripped):
            return []
        summaries = [ln for ln in stripped if _SUMMARY.match(ln)]
        if len(summaries) != 1 or summaries[0] != stripped[-1]:
            return []
        counts = _parse_counts(_SUMMARY.match(stripped[-1]).group("body"))
        if counts is None:
            return []
        failed = counts.get("failed", 0)
        errors = counts.get("error", 0) + counts.get("errors", 0)
        if failed < 1 or errors:
            return []
        nodeids = []
        for ln in stripped:
            match = _FAILED_LINE.match(ln)
            if not match:
                continue
            rest = match.group("rest").strip()
            nodeid = rest.split(" - ", 1)[0].strip()
            if "::" not in nodeid:
                return []
            nodeids.append(nodeid)
        if len(nodeids) != failed or len(set(nodeids)) != failed:
            return []
        data = {
            "framework": "pytest",
            "failed_count": str(failed),
            "passed_count": str(counts.get("passed", 0)),
            "failed_nodeids": ", ".join(nodeids[:20]),
            "claim": "tests_failed_only_not_why",
        }
        return [self.build_observation(
            context=context, kind="test_failure",
            location=Location(line=len(lines)), data=data,
            raw_reference=stripped[-1][:300])]


@registry.register(ExtractorMetadata(
    extractor_id="test_output_pytest_extractor", version="1.0.0",
    source="test_output", produces_kinds=("test_failure",),
    description="Pytest summary tail proving N failed tests with matching FAILED nodeid lines; claims only that tests failed, never why."))
class TestOutputPytestExtractor(_TestFailureBase):
    EXTRACTOR_ID = "test_output_pytest_extractor"
    SOURCE = "test_output"
