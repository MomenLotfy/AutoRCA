"""The exception that ended a Python process: the last line of its log."""
from __future__ import annotations

import re

from extractors.base import BaseExtractor, Location
from extractors.registry import ExtractorMetadata, registry

_LAST = re.compile(r"^(?P<name>PermissionError|ConnectionRefusedError): \[Errno (?:1|13|111)\] .*$")


@registry.register(ExtractorMetadata(
    extractor_id="fatal_exception_extractor", version="1.0.0", source="traceback",
    produces_kinds=("fatal_exception",), description="Uncaught permission or connection errors."))
class FatalExceptionExtractor(BaseExtractor):
    EXTRACTOR_ID = "fatal_exception_extractor"

    def extract(self, context):
        lines = context.raw_content.rstrip().splitlines()
        if not lines or "Traceback (most recent call last):" not in context.raw_content:
            return []
        match = _LAST.match(lines[-1])
        if not match:
            return []
        return [self.build_observation(
            context=context, kind="fatal_exception", location=Location(line=len(lines)),
            data={"exception": match["name"], "crash_proven": "false"},
            raw_reference=lines[-1][:300])]
