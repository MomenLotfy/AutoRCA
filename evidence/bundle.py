"""Cross-service bundle correlation (Wave 7d, ADR 0018).

Additive input only: each service is diagnosed by the unchanged
single-incident pipeline first. Causation (explained_by) is claimed
only when ALL hold, following the OOM precedent (identity + bounded
window + ordering, never time proximity alone):

- a declared dependency caller -> upstream in the bundle;
- caller diagnosed FT009 dependency_unreachable and its evidence
  text names the declared upstream host;
- upstream independently diagnosed (its own root cause, not FT009);
- upstream failure_at <= caller failure_at, gap <= 300s, both
  timestamps present (same-cluster collection assumption, stated);
- exactly one candidate upstream for the caller.

Anything else abstains on causation and reports both diagnoses.
Pure module: no file/network/subprocess access (access boundary
unchanged); callers read the bundle through existing policy layers.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

MAX_GAP_SECONDS = 300.0
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class BundleError(ValueError):
    pass


@dataclass(frozen=True)
class BundleService:
    name: str
    sources: Dict[str, str]
    failure_at: Optional[datetime] = None
    collected_at: Optional[datetime] = None


@dataclass(frozen=True)
class Bundle:
    bundle_id: str
    services: Dict[str, BundleService]
    dependencies: List[dict] = field(default_factory=list)


def _ts(value, field_name):
    if value is None:
        return None
    if not isinstance(value, str):
        raise BundleError(f"{field_name} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise BundleError(f"{field_name} is not ISO-8601") from None
    if parsed.tzinfo is None:
        raise BundleError(f"{field_name} must carry a timezone")
    return parsed.astimezone(timezone.utc)


def parse_bundle(text: str) -> Bundle:
    try:
        raw = json.loads(text)
    except ValueError:
        raise BundleError("bundle is not valid JSON") from None
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise BundleError("bundle schema_version must be 1")
    services_raw = raw.get("services")
    if not isinstance(services_raw, list) or not 2 <= len(services_raw) <= 16:
        raise BundleError("bundle needs 2..16 services")
    services = {}
    for entry in services_raw:
        if not isinstance(entry, dict):
            raise BundleError("service entry must be an object")
        name = entry.get("name")
        if not isinstance(name, str) or not _NAME.match(name):
            raise BundleError("service name must be a DNS label")
        if name in services:
            raise BundleError(f"duplicate service {name}")
        sources = entry.get("sources")
        if not isinstance(sources, dict) or not sources:
            raise BundleError(f"service {name} needs sources")
        for kind, content in sources.items():
            if not isinstance(content, str):
                raise BundleError(f"service {name} source {kind} must be text")
        services[name] = BundleService(
            name=name, sources=dict(sources),
            failure_at=_ts(entry.get("failure_at"), f"{name}.failure_at"),
            collected_at=_ts(entry.get("collected_at"), f"{name}.collected_at"))
    deps = raw.get("dependencies")
    if not isinstance(deps, list) or not deps:
        raise BundleError("bundle needs declared dependencies")
    for dep in deps:
        if not isinstance(dep, dict):
            raise BundleError("dependency must be an object")
        for key in ("from", "to", "host"):
            if not isinstance(dep.get(key), str) or not dep[key]:
                raise BundleError(f"dependency needs {key}")
        if dep["from"] not in services or dep["to"] not in services:
            raise BundleError("dependency names a service not in the bundle")
        if dep["from"] == dep["to"]:
            raise BundleError("dependency must not be reflexive")
    return Bundle(bundle_id=str(raw.get("bundle_id") or "bundle"),
                  services=services, dependencies=list(deps))


def _label(result):
    selected = getattr(result, "selected", None)
    return getattr(selected, "label", None) if selected else None


def _failure_type(result):
    selected = getattr(result, "selected", None)
    return getattr(selected, "failure_type_id", None) if selected else None


def correlate_bundle(bundle: Bundle, results: Dict[str, object]) -> dict:
    """results: service name -> PipelineResult (unchanged diagnosis)."""
    services = {
        name: {"status": getattr(results[name], "status", None),
               "label": _label(results[name]),
               "failure_type": _failure_type(results[name])}
        for name in bundle.services
    }
    correlations = []
    for dep in bundle.dependencies:
        caller, upstream, host = dep["from"], dep["to"], dep["host"]
        verdict, reason = "abstained", ""
        candidates = [d for d in bundle.dependencies if d["from"] == caller]
        caller_text = "\n".join(bundle.services[caller].sources.values())
        up_at = bundle.services[upstream].failure_at
        caller_at = bundle.services[caller].failure_at
        if len(candidates) != 1:
            reason = "multiple candidate upstreams; causation ambiguous"
        elif services[caller]["label"] != "dependency_unreachable":
            reason = "caller is not diagnosed dependency_unreachable"
        elif host not in caller_text:
            reason = "caller evidence does not name the declared upstream host"
        elif services[upstream]["status"] != "diagnosed" or not services[upstream]["label"]:
            reason = "upstream has no independent diagnosis"
        elif services[upstream]["label"] == "dependency_unreachable":
            reason = "upstream is itself a symptom, not a root cause"
        elif up_at is None or caller_at is None:
            reason = "failure timestamps missing; ordering unprovable"
        elif caller_at < up_at:
            reason = "caller failed before upstream; ordering refutes causation"
        elif (caller_at - up_at).total_seconds() > MAX_GAP_SECONDS:
            reason = "gap exceeds the bounded window"
        else:
            verdict, reason = "explained_by", (
                "declared dependency, caller names upstream host, upstream "
                "independently diagnosed, ordering and window satisfied")
        correlations.append({"caller": caller, "upstream": upstream,
                             "verdict": verdict, "reason": reason})
    explained = [c for c in correlations if c["verdict"] == "explained_by"]
    root = None
    if len(explained) == 1:
        up = explained[0]["upstream"]
        root = {"service": up, "label": services[up]["label"],
                "failure_type": services[up]["failure_type"]}
    return {"bundle_id": bundle.bundle_id, "services": services,
            "correlations": correlations, "root_cause": root}
