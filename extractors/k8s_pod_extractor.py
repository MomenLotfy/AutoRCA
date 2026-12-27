"""Container terminations from `kubectl get pod -o json` (a Pod or a List).

Reads a saved file only: no kubeconfig, no cluster access, no env values.
"""
from __future__ import annotations

import json

from extractors.base import BaseExtractor, Location
from extractors.registry import ExtractorMetadata, registry


@registry.register(ExtractorMetadata(
    extractor_id="k8s_pod_extractor", version="1.0.0", source="k8s_pod",
    produces_kinds=("k8s_termination",), description="Abnormal container terminations."))
class K8sPodExtractor(BaseExtractor):
    EXTRACTOR_ID = "k8s_pod_extractor"

    def extract(self, context):
        try:
            document = json.loads(context.raw_content)
            pods = document["items"] if document.get("kind") == "List" else [document]
            if any(pod.get("kind") != "Pod" for pod in pods):
                raise ValueError("not a Pod")
            return [o for pod in pods for o in self._pod(context, pod)]
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError("k8s_pod: expected `kubectl get pod -o json` output") from error

    def _pod(self, context, pod):
        meta, spec, status = pod["metadata"], pod["spec"], pod.get("status", {})
        limited = {c["name"]: bool(c.get("resources", {}).get("limits", {}).get("memory"))
                   for c in spec.get("containers", []) + spec.get("initContainers", [])}
        for item in status.get("initContainerStatuses", []) + status.get("containerStatuses", []):
            ended = [s["terminated"] for s in (item.get("state", {}), item.get("lastState", {}))
                     if s.get("terminated", {}).get("exitCode", 0) != 0]
            if not ended:
                continue
            # One fact per container; an OOM kill outranks a later plain error.
            last = next((t for t in ended if t.get("reason") == "OOMKilled"), ended[0])
            name, namespace = item["name"], meta.get("namespace", "")
            reason, code = last.get("reason", ""), str(last["exitCode"])
            yield self.build_observation(
                context=context, kind="k8s_termination", location=Location(line=1),
                data={"namespace": namespace, "pod": meta["name"], "container": name,
                      "reason": reason, "exit_code": code,
                      "has_memory_limit": "true" if limited.get(name) else "false",
                      "restarts": str(item.get("restartCount", 0)),
                      "waiting_reason": item.get("state", {}).get("waiting", {}).get("reason", "")},
                raw_reference=(f"pod={namespace}/{meta['name']} container={name} "
                               f"reason={reason} exitCode={code}"))
