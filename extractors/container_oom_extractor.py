"""Docker events + kernel log extractors for container memory-limit OOM.

Supported: `docker events --format '{{json .}}'` and `journalctl -k -o short-unix`
on cgroup v2 with the systemd cgroup driver. Anything else yields no proof.
"""
from __future__ import annotations

import json
import re

from extractors.base import BaseExtractor, Location
from extractors.registry import ExtractorMetadata, registry

_OOM = re.compile(r"^\s*(?P<ts>\d+\.\d+)\s+\S+\s+kernel:\s+oom-kill:(?P<body>.*)$")
_SCOPE = re.compile(r"oom_memcg=/system\.slice/docker-(?P<id>[0-9a-f]{64})\.scope,")


@registry.register(ExtractorMetadata(
    extractor_id="docker_events_extractor", version="1.0.0", source="docker_events",
    produces_kinds=("container_exit",), description="Container exits with code 137."))
class DockerEventsExtractor(BaseExtractor):
    EXTRACTOR_ID = "docker_events_extractor"

    def extract(self, context):
        observations, starts, recognized = [], {}, 0
        for number, line in enumerate(context.raw_content.splitlines(), 1):
            try:
                event = json.loads(line)
                if event["Type"] != "container":
                    recognized += 1
                    continue
                action, actor = event["Action"], event["Actor"]
                cid, attrs = actor["ID"], actor.get("Attributes", {})
                seconds = event["timeNano"] / 1e9
            except (ValueError, KeyError, TypeError):
                continue
            recognized += 1
            if action == "start":
                starts[cid] = seconds
            if action != "die" or attrs.get("exitCode") != "137":
                continue
            observations.append(self.build_observation(
                context=context, kind="container_exit", location=Location(line=number),
                data={"container_id": cid, "container_name": attrs.get("name", ""),
                      "exit_code": "137", "time": seconds, "started": starts.get(cid),
                      "memcg_oom_proven": "false"},
                raw_reference=f"die exitCode=137 container={cid}"))
        if context.raw_content.strip() and not recognized:
            raise ValueError("docker_events: expected `docker events --format '{{json .}}'` lines")
        return observations


@registry.register(ExtractorMetadata(
    extractor_id="kernel_oom_extractor", version="1.0.0", source="kernel_log",
    produces_kinds=("kernel_memcg_oom",), description="Kernel OOM at a container's own limit."))
class KernelOomExtractor(BaseExtractor):
    EXTRACTOR_ID = "kernel_oom_extractor"

    def extract(self, context):
        observations = []
        for number, line in enumerate(context.raw_content.splitlines(), 1):
            if "oom-kill:" not in line:
                continue
            match = _OOM.match(line)
            if not match:
                raise ValueError("kernel_log: use `journalctl -k -o short-unix`")
            body = match["body"]
            scope = _SCOPE.search(body)
            if "constraint=CONSTRAINT_MEMCG," not in body or not scope:
                continue
            observations.append(self.build_observation(
                context=context, kind="kernel_memcg_oom", location=Location(line=number),
                data={"container_id": scope["id"], "time": float(match["ts"]),
                      "matched_exit": "false"},
                raw_reference=line.strip()))
        return observations
