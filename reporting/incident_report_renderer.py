"""
reporting/incident_report_renderer.py
-----------------------------------------------------------------------------
يحوّل PipelineResult لتقرير نصي مقروء بالبشر: الحكم أولًا، ثم الأدلة
المؤيدة بمصدرها وقاعدتها، والأدلة المعارضة (أو نفيها صراحة)، والمرشحون
الآخرون، والخطوة التالية، وملخص الاستخراج أخيرًا. التنسيق حتمي بالكامل —
لا يستدعي أي LLM.

الثقة وزن قاعدة (rule weight) مش احتمال مُقاس، وبتتسمى كده صراحة.
"الخطوة التالية" نص ثابت من fix_hints أو قوالب missing_evidence.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from engine.rule_engine import Hypothesis
from pipeline import PipelineResult
from redaction import redact_text
from reporting.fix_suggestion import suggest_fix
from reporting.missing_evidence import SUFFICIENCY_TEXT, missing_evidence, next_steps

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

_FAILED_OUTCOMES = ("failed", "cancelled_or_timed_out")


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
        suggest_fix_patch: bool = False,
        incident_memory: Optional[dict] = None,
    ) -> str:
        if result.selected is None:
            body = self._render_no_root_cause(result)
        else:
            body = self._render_selected(
                result,
                commit_sha=commit_sha,
                confidence=confidence,
                severity=severity,
                suggest_fix_patch=suggest_fix_patch,
                incident_memory=incident_memory,
            )
        extraction = self._render_extraction(result)
        return redact_text(f"{body}\n\n{extraction}" if extraction else body)

    # ------------------------------------------------------------------
    def _render_extraction(self, result: PipelineResult) -> str:
        """ملخص سطر واحد؛ القائمة الكاملة بس لو فيه فشل — الفشل لازم يفضل صريح."""
        entries = getattr(result, "extraction", ()) or ()
        if not entries:
            return ""
        completed = sum(1 for e in entries if str(e.get("outcome", "")).startswith("completed"))
        skipped = sum(1 for e in entries if e.get("outcome") == "skipped")
        failed = sum(1 for e in entries if e.get("outcome") in _FAILED_OUTCOMES)
        summary = f"Extraction: {completed} completed, {skipped} skipped, {failed} failed"
        if not failed:
            return summary
        summary += " (evidence not obtained, not evidence of absence)"
        lines = [summary, "Extraction"]
        for entry in entries:
            outcome = entry.get("outcome", "")
            label = _EXTRACTION_LABELS.get(outcome, outcome)
            detail = ""
            if outcome == "failed" and entry.get("error_type"):
                message = redact_text(str(entry.get("message", "")))
                detail = f" ({entry['error_type']}: {message})"
            lines.append(f"  - {entry.get('extractor_id')} [{entry.get('source')}]: {label}{detail}")
        return "\n".join(lines)

    def _contradicting(self, result: PipelineResult) -> List[dict]:
        decision = getattr(result, "decision", None)
        ids = set(getattr(decision, "contradicting_ids", ()) or ())
        items = [e for e in result.evidence_list if e.get("id") in ids]
        if not items:
            items = [e for e in result.evidence_list if e.get("polarity") == "contradicts"]
        return items

    def _evidence_lines(self, items: List[dict], marker: str,
                          lines_by_id: Dict[str, int]) -> List[str]:
        lines: List[str] = []
        for evidence in items:
            source_label = _SOURCE_LABELS.get(evidence["source"], evidence["source"])
            rule = evidence.get("classification_rule_id")
            rule_text = f" -- rule {rule}" if rule else ""
            line = lines_by_id.get(evidence.get("observation_id"))
            numbered = evidence["source"] in ("docker_events", "kernel_log")
            where = f" (line {line})" if line and numbered else ""
            lines.append(f"  {marker} {source_label}{rule_text}{where}")
            raw_ref = str(evidence.get("raw_reference") or "(no raw reference)").strip()
            lines.append(f"      {raw_ref}")
        return lines

    def _contradicting_section(self, result: PipelineResult,
                                 lines_by_id: Dict[str, int]) -> List[str]:
        items = self._contradicting(result)
        lines = ["", "Contradicting Evidence:"]
        if not items:
            lines.append("  None found.")
        else:
            lines += self._evidence_lines(items, "[-]", lines_by_id)
        return lines

    # ------------------------------------------------------------------
    def _render_no_root_cause(self, result: PipelineResult) -> str:
        decision = getattr(result, "decision", None)
        reason = getattr(decision, "reason_code", None)
        headline = _OUTCOME_HEADLINES.get(reason, "No root cause identified.")
        lines_by_id = {o.id: o.location.line for o in result.observations}

        lines = ["Root Cause Analysis", "-" * 40, "", headline]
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
            why_not = SUFFICIENCY_TEXT.get(getattr(decision, "sufficiency_detail", "") or "")
            for index, h in enumerate(result.hypotheses):
                suffix = f" -- not accepted: {why_not}" if index == 0 and why_not else ""
                lines.append(
                    f"  - {self._humanize_label(h.label)} ({h.failure_type_id}, "
                    f"score {h.score:.2f} rule weight, status={h.status}){suffix}"
                )
        elif reason in (None, "NO_MATCHING_EVIDENCE"):
            lines.append("No matching evidence found in the provided inputs.")
        else:
            why_not = SUFFICIENCY_TEXT.get(
                getattr(decision, "sufficiency_detail", "") or "")
            if why_not:
                lines += ["", f"Candidate not accepted: {why_not}."]
        if result.observations:
            lines += ["", "Observed (not enough to prove a cause):"]
            for item in result.observations[:10]:
                label = _SOURCE_LABELS.get(item.source, item.source)
                lines.append(f"  - {label}: {str(item.raw_reference or '').strip()}")
        lines += self._contradicting_section(result, lines_by_id)
        needs = missing_evidence(result) or [
            "Collect the pod file (--k8s-pod) and the container's previous log "
            "(--docker-log), then analyze again."
        ]
        lines += ["", "Missing Evidence / Next Step:"] + [f"  - {text}" for text in needs]
        return "\n".join(lines)

    # ------------------------------------------------------------------
    def _render_selected(
        self,
        result: PipelineResult,
        *,
        commit_sha: Optional[str],
        confidence: Optional[float],
        severity: Optional[str] = None,
        suggest_fix_patch: bool = False,
        incident_memory: Optional[dict] = None,
    ) -> str:
        selected: Hypothesis = result.selected
        evidence_by_id = {e["id"]: e for e in result.evidence_list}
        lines_by_id = {o.id: o.location.line for o in result.observations}
        confidence_value = confidence if confidence is not None else selected.score

        lines: List[str] = [
            "Root Cause Analysis",
            "-" * 40,
            "",
            f"Root Cause: {self._humanize_label(selected.label)} ({selected.failure_type_id})",
        ]
        if selected.description:
            lines.append(f"  {selected.description}")
        lines.append(
            f"Confidence (rule weight, not a probability): {confidence_value:.2f}"
        )
        if severity:
            lines.append(f"Severity: {severity}")
        lines += ["", "Supporting Evidence:"]

        supporting: List[dict] = []
        for link in selected.links:
            if link.relation != "supports":
                continue
            evidence = evidence_by_id.get(link.evidence_id)
            if evidence is None:
                lines.append(f"  [+] {link.evidence_id} (evidence details unavailable)")
            else:
                supporting.append(evidence)
        lines += self._evidence_lines(supporting, "[+]", lines_by_id)

        lines += self._contradicting_section(result, lines_by_id)

        decision = getattr(result, "decision", None)
        candidates = list(getattr(decision, "candidates", ()) or result.hypotheses)
        others = [h for h in candidates if h is not selected and h.id != selected.id]
        if others:
            lines += ["", "Other Candidates Considered:"]
            for h in others:
                lines.append(
                    f"  - {self._humanize_label(h.label)} ({h.failure_type_id}, "
                    f"score {h.score:.2f} rule weight) -- {h.status}"
                )

        uses_diff = any(
            evidence_by_id.get(link.evidence_id, {}).get("source") == "git_diff"
            for link in selected.links
        )
        if commit_sha and uses_diff:
            lines += ["", "Related Change:", f"  commit {commit_sha}"]

        suggestion = suggest_fix(result, include_patch=suggest_fix_patch)
        if suggestion:
            lines += ["", "Fix Suggestion (approve before applying):"]
            for index, step in enumerate(suggestion["steps"], 1):
                lines.append(f"  {index}. {step}")
            if suggestion.get("patch_guidance"):
                lines += ["", "  Patch-like guidance (placeholder values only):"]
                lines += [f"    {line}" for line in suggestion["patch_guidance"].splitlines()]
            lines.append(f"  {suggestion['note']}")

        if incident_memory:
            names = ", ".join(
                incident_memory.get("matched_evidence_names") or [])
            lines += ["", "Seen Before (incident memory):",
                      f"  This failure was diagnosed "
                      f"{incident_memory['count']} time(s) before "
                      f"(matched: {names}; last "
                      f"{str(incident_memory.get('last_seen') or '')[:10]})."]
            if incident_memory.get("last_resolution"):
                lines.append(
                    f"  Last resolution: {incident_memory['last_resolution']}")

        lines += ["", "Next Step:"]
        for step in next_steps(result, self._fix_hints):
            lines.append(f"  {step}")
        lines.append(f"  [Deterministic guidance for {selected.failure_type_id}]")
        return "\n".join(lines)

    @staticmethod
    def _humanize_label(label: str) -> str:
        return label.replace("_", " ").capitalize()
