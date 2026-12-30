"""What would be needed to turn an abstention into a diagnosis.

Deterministic templates only: keyed by the decision reason, the
sufficiency detail the engine recorded, and the observation kinds present.
Every non-diagnosed outcome yields at least one concrete next step naming
an artifact to collect; no template promises a diagnosis.
"""
from __future__ import annotations

_NEEDS = {
    "crash": "Proof that the exception ended the process: add the pod file (--k8s-pod) showing exit 1.",
    "FT001": "Proof from the code: analyze with the application repository and its commit diff.",
    "FT011": "Proof of an OOM kill: a pod reporting OOMKilled, or docker events together with the kernel log.",
}

# Why the leading candidate was not accepted, keyed by the sufficiency
# detail code the engine set at the exact branch that decided the reason.
SUFFICIENCY_TEXT = {
    "min_supporting_evidence": "not enough independent supporting evidence",
    "proven_context_missing": "proven context required but not present",
    "decisive_contradiction": "contradicted by attributable evidence",
    "min_gap": "too close to the next candidate to distinguish",
    "min_score": "score below the minimum required to select a cause",
    "extraction_incomplete": "required extraction did not complete",
    "no_matching_evidence": "no evidence matched a supported failure type",
    "unsupported_failure_type": "the failure type is outside the supported taxonomy",
}

_REASON_NEXT_STEPS = {
    "NO_MATCHING_EVIDENCE": (
        "Collect the failing container's previous log and pod file "
        "(--docker-log and --k8s-pod), or the CI log of the failed job (--ci-log), "
        "and analyze again."
    ),
    "INSUFFICIENT_EVIDENCE": (
        "Collect the missing proof named above: the pod file (--k8s-pod) with its "
        "termination state, the container's previous log (--docker-log), and pod "
        "events (--k8s-events), then analyze again."
    ),
    "AMBIGUOUS_EVIDENCE": (
        "Collect evidence that separates the top candidates: the pod file "
        "(--k8s-pod), pod events (--k8s-events), and the full previous log "
        "(--docker-log), then analyze again."
    ),
    "CONFLICTING_EVIDENCE": (
        "Check whether the service recovered after the error: collect the full "
        "container log (--docker-log) including lines after the failure, and the "
        "pod file (--k8s-pod), then analyze again."
    ),
    "INCOMPLETE_ANALYSIS": (
        "Re-collect the source whose extraction failed and analyze again; a failed "
        "extraction means the evidence was not obtained, not that the fault is absent."
    ),
    "DEADLINE_EXCEEDED": (
        "Analyze again with smaller inputs (trim the log to the failure window) so "
        "extraction finishes within the time budget."
    ),
    "UNSUPPORTED_FAILURE_TYPE": (
        "Keep the raw log and pod file for a future taxonomy version; this version "
        "cannot classify this failure type."
    ),
    "UNSUPPORTED_PLATFORM": (
        "Run the analysis on a supported platform (Linux container or Kubernetes pod)."
    ),
    "ANALYSIS_ERROR": (
        "Retry the analysis; if it fails again, keep the inputs and report the error."
    ),
}

_GENERIC_NEXT_STEP = (
    "Collect the pod file (--k8s-pod), the container's previous log "
    "(--docker-log), and pod events (--k8s-events), then analyze again."
)


def missing_evidence(result) -> list:
    """Concrete next steps for a non-diagnosed result; never empty."""
    if result.decision is None or result.decision.status == "diagnosed":
        return []
    found = set()
    for item in result.observations:
        if item.kind == "fatal_exception" and item.data.get("crash_proven") != "true":
            found.add("crash")
        if item.kind == "key_error":
            found.add("FT001")
        if item.kind == "k8s_termination" and item.data.get("exit_code") == "137":
            found.add("FT011")
    steps = [text for kind, text in _NEEDS.items() if kind in found]
    reason_step = _REASON_NEXT_STEPS.get(result.decision.reason_code, _GENERIC_NEXT_STEP)
    if reason_step not in steps:
        steps.append(reason_step)
    return steps


def next_steps(result, fix_hints=None) -> list:
    """The report's next step(s): fix hint when diagnosed, else what to collect."""
    if result.decision is not None and result.decision.status == "diagnosed":
        selected = result.selected
        hint = (fix_hints or {}).get(selected.failure_type_id) if selected else None
        if hint:
            return [hint]
        return ["No fix hint configured for this failure type; use the supporting "
                "evidence above to address the cause, then redeploy and re-check."]
    return missing_evidence(result)
