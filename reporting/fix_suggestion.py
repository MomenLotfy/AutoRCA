"""Deterministic, evidence-specific fix suggestions.

Pure module: no file, network or subprocess access, so it needs no
access-boundary allowlist entry. Suggestions are guidance for a human to
review and approve; nothing here applies a change. Values are never
invented: where a value is needed the suggestion carries an explicit
placeholder such as <value-from-your-secret-store>. An abstention (or a
failed analysis) gets no fix suggestion at all.
"""
from __future__ import annotations

import re
from typing import Optional

from redaction import redact_text

APPROVAL_NOTE = (
    "Suggestion only: review and approve before applying anything; "
    "AutoRCA never applies a fix by itself."
)

_SAFE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-/ ]{0,119}$")


def _clean(value) -> Optional[str]:
    if value is None:
        return None
    text = " ".join(str(value).split())
    if not text or not _SAFE.match(text):
        return None
    return redact_text(text)


def _supporting_data(result) -> dict:
    """Merged observation data from evidence supporting the selection."""
    selected = getattr(result, "selected", None)
    if selected is None:
        return {}
    evidence_by_id = {e.get("id"): e for e in getattr(result, "evidence_list", [])}
    obs_by_id = {o.id: o for o in getattr(result, "observations", [])}
    merged: dict = {}
    for link in getattr(selected, "links", []) or []:
        if getattr(link, "relation", None) not in (None, "supports"):
            continue
        evidence = evidence_by_id.get(getattr(link, "evidence_id", None)) or {}
        obs = obs_by_id.get(evidence.get("observation_id"))
        if obs is not None:
            for key, value in (obs.data or {}).items():
                merged.setdefault(key, value)
    return merged


def _steps(ft: str, d: dict) -> Optional[tuple]:
    """Return (steps, patch_guidance_or_None) for a failure type."""
    name = _clean(d.get("key") or d.get("name"))
    module = _clean(d.get("module"))
    port = d.get("port") if isinstance(d.get("port"), int) else None
    missing = _clean(d.get("missing"))
    pod = _clean(d.get("pod"))
    namespace = _clean(d.get("namespace"))
    container = _clean(d.get("container") or d.get("container_name"))
    path = _clean(d.get("path"))
    command = _clean(d.get("command"))
    nodeids = _clean(d.get("failed_nodeids"))

    if ft == "FT001":
        target = f"environment variable {name}" if name else "the missing environment variable"
        patch = None
        if name:
            patch = (
                "# set the value from your secret store; never commit it\n"
                f"{name}=<value-from-your-secret-store>"
            )
        return ([
            f"Set {target} in the deployment environment or secret store.",
            "Verify it is present without printing its value, then redeploy.",
            "Confirm the service starts and the missing-variable error is gone.",
        ], patch)
    if ft == "FT002":
        target = f"package for module {module}" if module else "the missing package"
        patch = f"# add to the dependency manifest, pinned to a version you choose:\n{module}==<version>" if module else None
        return ([
            f"Add {target} to the dependency manifest and pin its version.",
            "Reinstall dependencies from the manifest in a clean environment.",
            "Verify the import succeeds before redeploying.",
        ], patch)
    if ft == "FT003":
        target = f"port {port}" if port else "the conflicting port"
        return ([
            f"Find what already holds {target} (for example: ss -ltnp).",
            "Stop the stale process/container, or reassign this service to a free port.",
            "Redeploy and confirm the service binds successfully.",
        ], None)
    if ft == "FT004":
        what = f"name {name} from module {module}" if name and module else "the imported name"
        patch = None
        if name and module:
            patch = (
                f"# the installed {module} does not provide {name}; either pin a\n"
                f"# version that does, or change the import of {name} to match it"
            )
        return ([
            f"Check which version provides {what}, or whether it was renamed/removed.",
            "Align the pinned version with the code, or fix the import.",
            "Run the failing import locally before redeploying.",
        ], patch)
    if ft == "FT005":
        where = f"build-context path {path}" if path else (
            f"build step: {command}" if command else "the failing build step")
        return ([
            f"Reproduce the failure at {where} with a local build.",
            "Fix the missing path or the step command; the log proves where, not why.",
            "Rebuild until the image builds cleanly before pushing.",
        ], None)
    if ft == "FT006":
        first = nodeids.split(",")[0].strip() if nodeids else None
        run = f"python -m pytest {first}" if first else "the first FAILED nodeid"
        return ([
            f"Reproduce locally: {run}.",
            "Read the first assertion failure; the output proves failures, not their cause.",
            "Fix the code or the test, then rerun the full suite.",
        ], None)
    if ft == "FT007":
        target = f"pod {namespace}/{pod}" if pod and namespace else "the pod"
        return ([
            f"Inspect {target}: kubectl describe pod and the probe configuration.",
            "Check the probe path, port and timeout against what the app serves.",
            "Fix the probe or the app, then watch restarts stop.",
        ], None)
    if ft == "FT008":
        target = f"required input/secret {name}" if name else "the named required input/secret"
        patch = None
        if name:
            patch = (
                "# supply it in CI configuration (repository/environment\n"
                f"# secrets or inputs); the value is yours to provide: {name}"
            )
        return ([
            f"Supply {target} in the CI configuration; the runner message does not say whether it was a secret or a plain input.",
            "Rerun the workflow and confirm the step starts.",
        ], patch)
    if ft == "FT009":
        return ([
            "Check the dependency is running and reachable from this service.",
            "Verify the host and port the service is configured to use.",
            "Retry only after the dependency accepts connections.",
        ], None)
    if ft == "FT010":
        return ([
            "Check the container user and securityContext against the file or volume ownership.",
            "Grant the least privilege needed; do not widen permissions broadly.",
            "Redeploy and confirm the permission error is gone.",
        ], None)
    if ft == "FT011":
        target = f"container {container}" if container else "the container"
        return ([
            f"Compare {target} memory usage against its limit and check for a leak.",
            "Rule out node memory pressure before changing the limit.",
            "Raise the limit only with usage evidence, then watch for repeat OOM kills.",
        ], None)
    if ft == "FT012":
        target = f"image reference ({missing})" if missing else "the image name and tag"
        return ([
            f"Verify {target} exists in the registry.",
            "Check the pull credentials/secret for that registry.",
            "Fix the reference or credentials, then redeploy.",
        ], None)
    if ft == "FT013":
        target = f"missing reference ({missing})" if missing else "the missing ConfigMap/Secret or key"
        patch = None
        if missing:
            patch = (
                "# create the referenced object in the pod namespace, or fix\n"
                f"# the reference; values are yours to provide: {missing}"
            )
        return ([
            f"Create {target} in the pod namespace, or fix the reference in the spec.",
            "Confirm the pod leaves CreateContainerConfigError and starts.",
        ], patch)
    if ft == "FT014":
        return ([
            "Check command and args in the pod spec against the image entrypoint.",
            "Run the same command in the image locally to reproduce.",
            "Fix the spec or entrypoint, then redeploy.",
        ], None)
    if ft == "FT015":
        target = f"pod {namespace}/{pod}" if pod and namespace else "the pod"
        return ([
            f"Read the scheduler message for {target}: kubectl describe pod.",
            "Fix node selectors, affinity, taints or resource requests it names.",
            "Confirm the pod schedules and starts.",
        ], None)
    return None


def suggest_fix(result, *, include_patch: bool = False) -> Optional[dict]:
    """Fix suggestion for a diagnosed result, else None.

    Patch-like guidance is included only when include_patch is set (the
    CLI --suggest-fix flag) and only where it is safe and specific.
    """
    decision = getattr(result, "decision", None)
    selected = getattr(result, "selected", None)
    if decision is None or getattr(decision, "status", None) != "diagnosed" \
            or selected is None:
        return None
    built = _steps(selected.failure_type_id, _supporting_data(result))
    if built is None:
        return None
    steps, patch = built
    suggestion = {
        "failure_type_id": selected.failure_type_id,
        "steps": [redact_text(step) for step in steps],
        "approval_required": True,
        "note": APPROVAL_NOTE,
    }
    if include_patch and patch:
        suggestion["patch_guidance"] = redact_text(patch)
    return suggestion


def generic_fix_steps(failure_type_id):
    """Evidence-free fix steps for a failure type, or [] if unknown.

    Used by recurrence tracking, where no single incident's evidence
    is available: steps carry no names, paths or values from any
    record, only the generic guidance for the type.
    """
    built = _steps(failure_type_id, {})
    if built is None:
        return []
    steps, _patch = built
    return [redact_text(step) for step in steps]


def add_bundle_fix_suggestions(report, results, *, include_patch=False):
    """Add per-service fix suggestions to a bundle report, in place.

    Presentation only: correlation verdicts and the root cause are
    untouched. A diagnosed service gets its own suggestion; an
    abstained/failed one gets None. The root cause (when causation
    was proven) carries the upstream service suggestion. Patch-like
    guidance only with include_patch (CLI --suggest-fix).
    """
    services = report.get("services") or {}
    for name, service in services.items():
        service["fix_suggestion"] = suggest_fix(
            (results or {}).get(name), include_patch=include_patch)
    root = report.get("root_cause")
    if root:
        root["fix_suggestion"] = (
            services.get(root.get("service")) or {}).get("fix_suggestion")
    return report
