"""Container terminations from `kubectl get pod -o json` (a Pod or a List).

Reads a saved file only: no kubeconfig, no cluster access, no env values.
"""
from __future__ import annotations

import json
import re

from extractors.base import BaseExtractor, Location
from extractors.registry import ExtractorMetadata, registry

_MISSING = re.compile(
    r'^(?:(?P<kind>configmap|secret) "[^"]+" not found'
    r"|couldn't find key \S+ in (?P<keyed>ConfigMap|Secret) \S+)$")
_EXEC = re.compile(r'exec: "[^"]+": (?:stat \S+: )?'
                   r"(?:no such file or directory|executable file not found in \$PATH|permission denied)")
_PULL_REASONS = ("ImagePullBackOff", "ErrImagePull")


@registry.register(ExtractorMetadata(
    extractor_id="k8s_pod_extractor", version="1.0.0", source="k8s_pod",
    produces_kinds=("k8s_termination", "k8s_waiting", "k8s_bad_command", "k8s_unschedulable"),
    description="Abnormal terminations and blocked container starts."))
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
        namespace = meta.get("namespace", "")
        for condition in status.get("conditions", []):
            if (condition.get("type"), condition.get("status"), condition.get("reason")) == (
                    "PodScheduled", "False", "Unschedulable"):
                yield self.build_observation(
                    context=context, kind="k8s_unschedulable", location=Location(line=1),
                    data={"namespace": namespace, "pod": meta["name"]},
                    raw_reference=(f"pod={namespace}/{meta['name']} Unschedulable: "
                                   f"{str(condition.get('message', ''))[:300]}"))
        for item in status.get("initContainerStatuses", []) + status.get("containerStatuses", []):
            ended = [s["terminated"] for s in (item.get("state", {}), item.get("lastState", {}))
                     if s.get("terminated", {}).get("exitCode", 0) != 0]
            waiting = item.get("state", {}).get("waiting", {})
            for part in (waiting, item.get("state", {}).get("terminated", {}),
                         item.get("lastState", {}).get("terminated", {})):
                found = _EXEC.search(str(part.get("message", "")))
                if found and part.get("reason") in ("StartError", "RunContainerError", "ContainerCannotRun"):
                    yield self.build_observation(
                        context=context, kind="k8s_bad_command", location=Location(line=1),
                        data={"namespace": namespace, "pod": meta["name"], "container": item["name"]},
                        raw_reference=(f"pod={namespace}/{meta['name']} container={item['name']} "
                                       f"{found.group(0)[:300]}"))
                    break
            blocked = self._blocked(context, meta, item["name"], waiting)
            if blocked:
                yield blocked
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

    def _blocked(self, context, meta, container, waiting):
        reason, message = waiting.get("reason", ""), str(waiting.get("message", ""))
        missing = _MISSING.match(message) if reason == "CreateContainerConfigError" else None
        if reason not in _PULL_REASONS and not missing:
            return None
        found = (missing["kind"] or missing["keyed"]).lower() if missing else ""
        namespace = meta.get("namespace", "")
        return self.build_observation(
            context=context, kind="k8s_waiting", location=Location(line=1),
            data={"namespace": namespace, "pod": meta["name"], "container": container,
                  "cause": "image_pull" if reason in _PULL_REASONS else "missing_config",
                  "missing": found},
            raw_reference=(f"pod={namespace}/{meta['name']} container={container} "
                           f"{reason}: {message[:300]}"))
