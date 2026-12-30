"""FT004: the module was found, the name was not (version/path skew).

Diagnoses only an uncaught ImportError that ends the evidence:
``ImportError: cannot import name 'X' from 'Y' (/abs/path.py)`` as the
last meaningful line of a traceback. The parenthesized absolute path is
the distinguishing evidence against FT002: the module resolved to a real
file, so this is not a missing dependency. Deliberately abstains on:
handled imports (anything after the fatal line), partially initialized
modules (circular import, a code-structure claim), unknown location
(no resolved path), and two cannot-import lines (ambiguous which died).

Sources: traceback and ci_log diagnose from the fatal tail alone, like
FT002; docker_output additionally requires crashed-pod proof
(crash_proven, flipped only by correlate_fatal_exception on exactly one
Error termination with exit code 1).
"""
from __future__ import annotations

import re
from typing import List, Optional

from extractors.base import BaseExtractor, Location, Observation
from extractors.registry import ExtractorMetadata, registry

_CANNOT_IMPORT = re.compile(
    r"^ImportError: cannot import name '(?P<name>[A-Za-z_][A-Za-z0-9_]*)' "
    r"from '(?P<module>[A-Za-z_][A-Za-z0-9_.]*)' "
    r"\((?P<path>/[^()\n]+\.py)\)$"
)
_CI_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+")
# Lines GitHub Actions appends after a failed step; not app output.
_CI_TAIL = re.compile(
    r"^((?:##\[error\]|Error: )Process completed with exit code \d+\.|##\[(group|endgroup|warning)\].*|"
    r"Cleaning up orphan processes.*|Terminate orphan process.*)$"
)


def _meaningful_lines(raw: str, source: str) -> List[str]:
    lines = []
    for line in raw.splitlines():
        if source == "ci_log":
            line = _CI_TIMESTAMP.sub("", line.lstrip("\ufeff"))
        lines.append(line.rstrip())
    while lines and not lines[-1].strip():
        lines.pop()
    if source == "ci_log":
        while lines and _CI_TAIL.match(lines[-1].strip()):
            lines.pop()
    return lines


class _ImportErrorBase(BaseExtractor):
    SOURCE = ""

    def extract(self, context) -> List[Observation]:
        raw = context.raw_content or ""
        if "Traceback (most recent call last):" not in raw:
            return []
        lines = _meaningful_lines(raw, self.SOURCE)
        if not lines:
            return []
        matches = [ln for ln in lines if _CANNOT_IMPORT.match(ln.strip())]
        if len(matches) != 1:
            return []
        match = _CANNOT_IMPORT.match(lines[-1].strip())
        if not match:
            return []
        data = {
            "name": match.group("name"),
            "module": match.group("module"),
            "module_path": match.group("path"),
        }
        if self.SOURCE == "docker_output":
            data["crash_proven"] = "false"
            data["fatal_exit_code"] = "1"
        return [self.build_observation(
            context=context, kind="import_error",
            location=Location(line=len(lines)), data=data,
            raw_reference=lines[-1].strip()[:300])]


@registry.register(ExtractorMetadata(
    extractor_id="import_error_traceback_extractor", version="1.0.0",
    source="traceback", produces_kinds=("import_error",),
    description="Uncaught cannot-import-name ImportError ending a traceback, module resolved to a real path."))
class ImportErrorTracebackExtractor(_ImportErrorBase):
    EXTRACTOR_ID = "import_error_traceback_extractor"
    SOURCE = "traceback"


@registry.register(ExtractorMetadata(
    extractor_id="import_error_ci_log_extractor", version="1.0.0",
    source="ci_log", produces_kinds=("import_error",),
    description="Uncaught cannot-import-name ImportError ending a CI log step."))
class ImportErrorCILogExtractor(_ImportErrorBase):
    EXTRACTOR_ID = "import_error_ci_log_extractor"
    SOURCE = "ci_log"


@registry.register(ExtractorMetadata(
    extractor_id="import_error_docker_output_extractor", version="1.0.0",
    source="docker_output", produces_kinds=("import_error",),
    description="Uncaught cannot-import-name ImportError ending a container log; needs crashed-pod proof."))
class ImportErrorDockerOutputExtractor(_ImportErrorBase):
    EXTRACTOR_ID = "import_error_docker_output_extractor"
    SOURCE = "docker_output"
