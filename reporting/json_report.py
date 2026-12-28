"""Machine-readable result. No timestamps or run ids: same input, same bytes."""
from __future__ import annotations

from redaction import redact_text
from reporting.missing_evidence import missing_evidence

SCHEMA_VERSION = 1


def build_json_report(result, confidence, taxonomy, fix_hints) -> dict:
    decision, selected = result.decision, result.selected
    lines = {o.id: o.location.line for o in result.observations}
    root_cause = None
    if decision.status == "diagnosed":
        kind = taxonomy[selected.failure_type_id]
        root_cause = {
            "id": selected.id, "label": selected.label,
            "failure_type_id": selected.failure_type_id, "type": kind["type"],
            "severity": kind["default_severity"], "confidence": confidence,
            "description": selected.description,
            "suggested_fix": fix_hints.get(selected.failure_type_id),
        }
    links = {l.evidence_id: l.relation for l in selected.links} if selected else {}
    return {
        "schema_version": SCHEMA_VERSION, "status": decision.status,
        "reason_code": decision.reason_code, "root_cause": root_cause,
        "evidence": [
            {"id": e["id"], "source": e["source"], "type": e["type"],
             "rule_id": e["classification_rule_id"],
             "line": (lines.get(e["observation_id"])
                      if e["source"] in ("docker_events", "kernel_log") else None),
             "relation": links.get(e["id"]),
             "summary": redact_text(str(e.get("raw_reference") or ""))}
            for e in result.evidence_list
        ],
        "missing_evidence": missing_evidence(result),
        "extraction": [dict(item) for item in result.extraction],
    }
