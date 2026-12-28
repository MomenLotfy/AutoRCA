"""
reporting/incident_report_renderer.py
-----------------------------------------------------------------------------
يحوّل PipelineResult لتقرير نصي مقروء بالبشر، بنفس الشكل المتفق عليه
(Root Cause / Confidence / Supporting Evidence / Related Change /
Recommended Fix). التنسيق حتمي بالكامل — لا يستدعي أي LLM.

Supporting Evidence هنا نص مقروء (مصدر الدليل + raw_reference)، مبني من
evidence_list الفعلي في PipelineResult — مش IDs مجردة، عشان يقرب لشكل
تقرير بشري حقيقي.

حقل "Recommended Fix" مصدره fix_hints في rules.config.json (نص ثابت
مكتوب مسبقًا)، ومُعلَّم صراحة في التقرير نفسه كـ placeholder لحد ما يتم
دمج LLM حقيقي يولّد شرح وخطوات مخصصة للحادثة.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

from typing import Dict, List, Optional

from engine.rule_engine import Hypothesis
from pipeline import PipelineResult
from redaction import redact_text
from reporting.missing_evidence import missing_evidence

_SOURCE_LABELS = {
    "traceback": "Application traceback",
    "git_diff": "Git diff",
    "docker_output": "Docker output",
    "ci_log": "CI log",
    "test_output": "Test output",
    "docker_events": "Docker events",
    "kernel_log": "Kernel log",
    "k8s_pod": "Kubernetes pod",
    "k8s_events": "Kubernetes events",
}


_OUTCOME_HEADLINES = {
    "NO_MATCHING_EVIDENCE": "No evidence matching a supported failure type was found.",
    "INSUFFICIENT_EVIDENCE": (
        "Evidence was found, but it does not meet the sufficiency requirements of the "
        "matching rule."
    ),
    "AMBIGUOUS_EVIDENCE": (
        "Several candidates are plausible and the evidence cannot distinguish between them."
    ),
    "CONFLICTING_EVIDENCE": (
        "The leading candidate is contradicted by attributable evidence from the same analysis."
    ),
    "INCOMPLETE_ANALYSIS": (
        "Required extraction did not complete, so the remaining evidence is not enough to decide."
    ),
    "UNSUPPORTED_FAILURE_TYPE": (
        "A failure signature was observed, but its type is outside the supported taxonomy."
    ),
    "UNSUPPORTED_PLATFORM": "This platform is not supported by this version.",
    "ANALYSIS_ERROR": "The analysis could not be completed safely.",
}



_EXTRACTION_LABELS = {
    "completed_with_evidence": "completed with evidence",
    "completed_without_evidence": "completed without evidence",
    "failed": "failed - evidence not obtained (not evidence of absence)",
    "skipped": "skipped (no source of this kind supplied)",
    "cancelled_or_timed_out": (
        "cancelled or timed out - evidence not obtained (not evidence of absence)"
    ),
}

class IncidentReportRenderer:
    def __init__(self, fix_hints: Dict[str, str]) -> None:
        self._fix_hints = fix_hints

    def render(
        self,
        result: PipelineResult,
        *,
        commit_sha: Optional[str] = None,
        confidence: Optional[float] = None,
        severity: Optional[str] = None,
    ) -> str:
        if result.selected is None:
            body = self._render_no_root_cause(result)
        else:
            evidence_by_id = {e["id"]: e for e in result.evidence_list}
            body = self._render_selected(
                result.selected,
                evidence_by_id=evidence_by_id,
                commit_sha=commit_sha,
                confidence=confidence,
                severity=severity,
                lines_by_id={o.id: o.location.line for o in result.observations},
            )

        extraction = self._render_extraction(result)
        return redact_text(f"{extraction}\n\n{body}" if extraction else body)

    def _render_extraction(self, result: PipelineResult) -> str:
        """
        حالة كل extractor، في كل النتائج — مش بس لما القرار يكون امتناع.
        الفشل بيتكتب صريح إنه "الدليل ما اتجابش" ومش دليل على غياب العطل.
        """
        entries = getattr(result, "extraction", ()) or ()
        if not entries:
            return ""
        lines = ["Extraction"]
        for entry in entries:
            outcome = entry.get("outcome", "")
            label = _EXTRACTION_LABELS.get(outcome, outcome)
            detail = ""
            if outcome == "failed" and entry.get("error_type"):
                message = redact_text(str(entry.get("message", "")))
                detail = f" ({entry['error_type']}: {message})"
            lines.append(f"  - {entry.get('extractor_id')} [{entry.get('source')}]: {label}{detail}")
        return "\n".join(lines)

    def _render_no_root_cause(self, result: PipelineResult) -> str:
        decision = getattr(result, "decision", None)
        reason = getattr(decision, "reason_code", None)
        headline = _OUTCOME_HEADLINES.get(reason, "No root cause identified.")

        lines = [
            "Root Cause Analysis",
            "-" * 40,
            "",
            headline,
        ]
        if reason:
            lines.append(f"Outcome: {getattr(decision, 'status', 'abstained')} ({reason})")
        failures = getattr(decision, "extraction_failures", ()) or ()
        if failures:
            lines.append("")
            lines.append("Extraction did not complete for:")
            for failure in failures:
                lines.append(
                    f"  - {failure.extractor_id} ({failure.source}): {failure.error_type}"
                )
        if result.hypotheses:
            lines.append("")
            lines.append("Candidate hypotheses considered (ranked, none accepted):")
            for h in result.hypotheses:
                lines.append(f"  - {h.label}  (score={h.score}, status={h.status})")
        elif reason in (None, "NO_MATCHING_EVIDENCE"):
            lines.append("No matching evidence found in the provided inputs.")
        if result.observations:
            lines += ["", "Observed (not enough to prove a cause):"]
            for item in result.observations[:10]:
                label = _SOURCE_LABELS.get(item.source, item.source)
                lines.append(f"  - {label}: {str(item.raw_reference or '').strip()}")
        needs = missing_evidence(result)
        if needs:
            lines += ["", "Missing evidence:"] + [f"  - {text}" for text in needs]
        return "\n".join(lines)

    def _render_selected(
        self,
        selected: Hypothesis,
        *,
        evidence_by_id: Dict[str, dict],
        commit_sha: Optional[str],
        confidence: Optional[float],
        severity: Optional[str] = None,
        lines_by_id: Optional[Dict[str, int]] = None,
    ) -> str:
        confidence_value = confidence if confidence is not None else selected.score
        confidence_pct = round(confidence_value * 100)

        lines: List[str] = [
            "Root Cause Analysis",
            "-" * 40,
            "",
            "Root Cause:",
            f"  {self._humanize_label(selected.label)}",
            "",
            "Confidence:",
            f"  {confidence_pct}%",
            "",
            *(["Severity:", f"  {severity}", ""] if severity else []),
            "Supporting Evidence:",
            "",
        ]

        for link in selected.links:
            evidence = evidence_by_id.get(link.evidence_id)
            marker = "[+]" if link.relation == "supports" else "[-]"
            if evidence is None:
                lines.append(f"{marker} {link.evidence_id} (evidence details unavailable)")
                continue
            source_label = _SOURCE_LABELS.get(evidence["source"], evidence["source"])
            raw_ref = evidence.get("raw_reference") or "(no raw reference)"
            line = (lines_by_id or {}).get(evidence.get("observation_id"))
            numbered = evidence["source"] in ("docker_events", "kernel_log")
            where = f" (line {line})" if line and numbered else ""
            lines.append(f"{marker} {source_label}{where}")
            lines.append(f"    {raw_ref.strip()}")
            lines.append("")

        uses_diff = any(
            evidence_by_id.get(link.evidence_id, {}).get("source") == "git_diff"
            for link in selected.links
        )
        if commit_sha and uses_diff:
            lines += ["Related Change:", f"  commit {commit_sha}", ""]

        fix_hint = self._fix_hints.get(selected.failure_type_id)
        lines.append("Recommended Fix:")
        if fix_hint:
            lines.append(f"  {fix_hint}")
            lines.append(
                "  [Deterministic placeholder -- will be replaced by "
                "LLM-generated guidance once integrated]"
            )
        else:
            lines.append("  No fix hint configured for this failure type.")

        return "\n".join(lines)

    @staticmethod
    def _humanize_label(label: str) -> str:
        return label.replace("_", " ").capitalize()
