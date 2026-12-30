"""FT008: a required CI input/secret was not supplied (GitHub Actions).

Only the exact runner shape diagnoses, in ci_log only:
``##[error]Input required and not supplied: NAME`` (recorded shape,
run 52821577964; ``Error:`` prefix also accepted) at the tail, optionally
followed by ``Error: Process completed with exit code 1.``, and nothing
after but Actions housekeeping. The runner message does NOT distinguish a secret
from a plain required input, so the diagnosis is labeled
missing_required_input_or_secret and never claims it was a secret.
The name is captured; there is no value to capture. A secret that is
present but empty produces no such line and abstains. Runtime env vars
stay FT001; this is CI configuration, not runtime environment.
"""
from __future__ import annotations

import re
from typing import List

from extractors.base import BaseExtractor, Location, Observation
from extractors.registry import ExtractorMetadata, registry

_NOT_SUPPLIED = re.compile(
    r"^(?:##\[error\]|Error: )Input required and not supplied: (?P<name>[A-Za-z0-9][A-Za-z0-9_-]*)$"
)
_EXIT_LINE = re.compile(r"^Error: Process completed with exit code 1\.$")
_CI_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+")
_CI_TAIL = re.compile(
    r"^(##\[(group|endgroup|warning)\].*|Cleaning up orphan processes.*|"
    r"Terminate orphan process.*)$"
)


@registry.register(ExtractorMetadata(
    extractor_id="missing_secret_ci_log_extractor", version="1.0.0",
    source="ci_log", produces_kinds=("missing_required_input",),
    description="GitHub Actions required input/secret not supplied, exact recorded runner shape at log tail."))
class MissingSecretCILogExtractor(BaseExtractor):
    EXTRACTOR_ID = "missing_secret_ci_log_extractor"

    def extract(self, context) -> List[Observation]:
        raw = context.raw_content or ""
        lines = [_CI_TIMESTAMP.sub("", ln.lstrip("\ufeff")).rstrip() for ln in raw.splitlines()]
        while lines and not lines[-1].strip():
            lines.pop()
        while lines and _CI_TAIL.match(lines[-1].strip()):
            lines.pop()
        if lines and _EXIT_LINE.match(lines[-1].strip()):
            lines.pop()
        if not lines:
            return []
        match = _NOT_SUPPLIED.match(lines[-1].strip())
        if not match:
            return []
        if sum(1 for ln in lines if _NOT_SUPPLIED.match(ln.strip())) != 1:
            return []
        return [self.build_observation(
            context=context, kind="missing_required_input",
            location=Location(line=len(lines)),
            data={"name": match.group("name"), "provider": "github_actions",
                  "secret_or_input": "undistinguished"},
            raw_reference=lines[-1].strip()[:300])]
