"""FT005: Docker image build failure, narrowly (Wave 7c).

Diagnoses only a buildkit log whose last meaningful line is exactly
one of two recorded shapes:
  failed to solve: failed to compute cache key: ... "<path>": not found
  failed to solve: process "<command>" did not complete successfully:
      exit code: N
The claim is only that the build failed at that step/context; it
never claims why the command failed. For the process shape, any
specific-cause marker in the log (missing distribution/package,
ModuleNotFoundError, permission denied, DNS failure) makes the
extractor abstain, so FT005 never swallows FT002/FT010/network
evidence. Sources: docker_output and ci_log (timestamps and Actions
housekeeping stripped). Access boundary: no change.
"""
from __future__ import annotations

import re
from typing import List

from extractors.base import BaseExtractor, Location, Observation
from extractors.registry import ExtractorMetadata, registry

_CONTEXT = re.compile(
    r'^(?:ERROR: failed to build: )?failed to solve: failed to compute cache key: .*'
    r'"(?P<path>[^"]+)": not found$')
_PROCESS = re.compile(
    r'^(?:ERROR: failed to build: )?failed to solve: process "(?P<command>.+)" did not complete '
    r'successfully: exit code: (?P<code>\d+)$')
_SPECIFIC_CAUSE = (
    "No matching distribution found",
    "Could not find a version that satisfies",
    "ModuleNotFoundError",
    "Permission denied",
    "Could not resolve host",
    "Temporary failure in name resolution",
    "Unable to locate package",
)
_CI_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+")
_CI_TAIL = re.compile(
    r"^((?:##\[error\]|Error: )Process completed with exit code \d+\.|"
    r"##\[(group|endgroup|warning)\].*|Cleaning up orphan processes.*|"
    r"Terminate orphan process.*)$")


def _meaningful_lines(raw: str, source: str) -> List[str]:
    lines = []
    for line in raw.splitlines():
        line = line.lstrip("\ufeff")
        if source == "ci_log":
            line = _CI_TIMESTAMP.sub("", line)
        lines.append(line.rstrip())
    while lines and not lines[-1].strip():
        lines.pop()
    if source == "ci_log":
        while lines and _CI_TAIL.match(lines[-1].strip()):
            lines.pop()
        while lines and not lines[-1].strip():
            lines.pop()
    return lines


class _DockerBuildBase(BaseExtractor):
    SOURCE = ""

    def extract(self, context) -> List[Observation]:
        raw = context.raw_content or ""
        lines = _meaningful_lines(raw, self.SOURCE)
        if not lines:
            return []
        tails = [ln for ln in lines if "failed to solve:" in ln]
        if len(tails) != 1:
            return []
        last = lines[-1].strip()
        match = _CONTEXT.match(last)
        if match:
            data = {"shape": "build_context", "path": match.group("path")}
        else:
            match = _PROCESS.match(last)
            if not match:
                return []
            if any(marker in raw for marker in _SPECIFIC_CAUSE):
                return []
            data = {"shape": "build_step",
                    "command": match.group("command")[:200],
                    "exit_code": match.group("code")}
        return [self.build_observation(
            context=context, kind="docker_build_failure",
            location=Location(line=len(lines)), data=data,
            raw_reference=last[:300])]


@registry.register(ExtractorMetadata(
    extractor_id="docker_build_docker_output_extractor", version="1.0.0",
    source="docker_output", produces_kinds=("docker_build_failure",),
    description="Buildkit failed-to-solve tail, narrow shapes, no specific-cause markers."))
class DockerBuildDockerOutputExtractor(_DockerBuildBase):
    EXTRACTOR_ID = "docker_build_docker_output_extractor"
    SOURCE = "docker_output"


@registry.register(ExtractorMetadata(
    extractor_id="docker_build_ci_log_extractor", version="1.0.0",
    source="ci_log", produces_kinds=("docker_build_failure",),
    description="Buildkit failed-to-solve tail inside a CI log, same narrow standard."))
class DockerBuildCILogExtractor(_DockerBuildBase):
    EXTRACTOR_ID = "docker_build_ci_log_extractor"
    SOURCE = "ci_log"
