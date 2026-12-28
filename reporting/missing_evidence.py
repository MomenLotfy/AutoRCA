"""What would be needed to turn an abstention into a diagnosis."""
from __future__ import annotations

_NEEDS = {
    "crash": "Proof that the exception ended the process: add the pod file (--k8s-pod) showing exit 1.",
    "FT001": "Proof from the code: analyze with the application repository and its commit diff.",
    "FT011": "Proof of an OOM kill: a pod reporting OOMKilled, or docker events together with the kernel log.",
}


def missing_evidence(result) -> list:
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
    return [text for kind, text in _NEEDS.items() if kind in found]
