"""Kubelet liveness kills from `kubectl get events -o json`."""
from __future__ import annotations

import json

from extractors.base import BaseExtractor, Location
from extractors.registry import ExtractorMetadata, registry


@registry.register(ExtractorMetadata(
    extractor_id="k8s_events_extractor", version="1.0.0", source="k8s_events",
    produces_kinds=("k8s_liveness_kill",), description="Containers killed for a failing liveness probe."))
class K8sEventsExtractor(BaseExtractor):
    EXTRACTOR_ID = "k8s_events_extractor"

    def extract(self, context):
        try:
            document = json.loads(context.raw_content)
            if document["kind"] != "List":
                raise ValueError("not a List")
            failed, killed = set(), set()
            for event in document["items"]:
                about, message = event["involvedObject"], str(event.get("message", ""))
                key = (about.get("namespace", ""), about.get("name", ""), about.get("fieldPath", ""))
                if event.get("reason") == "Unhealthy" and message.startswith("Liveness probe failed"):
                    failed.add(key)
                if event.get("reason") == "Killing" and "failed liveness probe" in message:
                    killed.add(key)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError("k8s_events: expected `kubectl get events -o json` output") from error
        # Both facts for the same container: the probe failed and the kubelet killed it for it.
        return [self.build_observation(
            context=context, kind="k8s_liveness_kill", location=Location(line=1),
            data={"namespace": ns, "pod": pod, "field": field},
            raw_reference=f"pod={ns}/{pod} {field}: liveness probe failed and the kubelet killed the container")
            for ns, pod, field in sorted(failed & killed)]
