"""Machine-readable result. No timestamps or run ids: same input, same bytes.

Schema version 1, additive only: Wave 3 added detail, sufficiency_detail,
candidates, contradicting_evidence, evidence polarity,
root_cause.confidence_kind and next_steps without removing or renaming
any existing field, so existing consumers keep working.
"""
from __future__ import annotations

from redaction import redact_text
from reporting.fix_suggestion import suggest_fix
from reporting.missing_evidence import missing_evidence, next_steps

SCHEMA_VERSION = 1


def build_json_report(result, confidence, taxonomy, fix_hints,
                      suggest_fix_patch=False, incident_memory=None) -> dict:
    decision, selected = result.decision, result.selected
    lines = {o.id: o.location.line for o in result.observations}
    root_cause = None
    if decision.status == "diagnosed":
        kind = taxonomy[selected.failure_type_id]
        root_cause = {
            "id": selected.id, "label": selected.label,
            "failure_type_id": selected.failure_type_id, "type": kind["type"],
            "severity": kind["default_severity"], "confidence": confidence,
            "confidence_kind": "rule_weight",
            "description": selected.description,
            "suggested_fix": fix_hints.get(selected.failure_type_id),
        }
    links = {l.evidence_id: l.relation for l in selected.links} if selected else {}

    def evidence_item(e):
        return {
            "id": e["id"], "source": e["source"], "type": e["type"],
            "rule_id": e["classification_rule_id"],
            "line": (lines.get(e["observation_id"])
                     if e["source"] in ("docker_events", "kernel_log") else None),
            "relation": links.get(e["id"]),
            "polarity": e.get("polarity", "supports"),
            "summary": redact_text(str(e.get("raw_reference") or "")),
        }

    contradicting_ids = set(getattr(decision, "contradicting_ids", ()) or ())
    contradicting = [
        {**evidence_item(e),
         "target_hypothesis_id": e.get("target_hypothesis_id"),
         "weight": e.get("weight")}
        for e in result.evidence_list
        if e["id"] in contradicting_ids or e.get("polarity") == "contradicts"
    ]
    candidates = list(getattr(decision, "candidates", ()) or result.hypotheses)
    return {
        "schema_version": SCHEMA_VERSION, "status": decision.status,
        "reason_code": decision.reason_code, "root_cause": root_cause,
        "detail": redact_text(str(getattr(decision, "detail", "") or "")),
        "sufficiency_detail": getattr(decision, "sufficiency_detail", "") or None,
        "candidates": [
            {"id": h.id, "label": h.label,
             "failure_type_id": h.failure_type_id,
             "score": h.score, "score_kind": "rule_weight", "status": h.status}
            for h in candidates
        ],
        "evidence": [evidence_item(e) for e in result.evidence_list],
        "contradicting_evidence": contradicting,
        "missing_evidence": missing_evidence(result),
        "next_steps": [redact_text(step) for step in next_steps(result, fix_hints)],
        "fix_suggestion": suggest_fix(result, include_patch=suggest_fix_patch),
        "incident_memory": incident_memory,
        "extraction": [dict(item) for item in result.extraction],
    }
