from __future__ import annotations

import re
from typing import List, Optional

from extractors.base import BaseExtractor, ExtractionContext, Location, Observation
from extractors.registry import ExtractorMetadata, registry

_NODE_EADDRINUSE_PATTERN = re.compile(
    r"EADDRINUSE.*?address already in use\s+"
    r"(?:[\d.:]*?:)?(?P<port>\d{2,5})\s*$",
    re.IGNORECASE | re.MULTILINE,
)

_PYTHON_ADDRESS_IN_USE_PATTERN = re.compile(
    r"OSError:\s*\[Errno 98\]\s*Address (?:already )?in use",
    re.IGNORECASE,
)
_NEARBY_PORT_PATTERN = re.compile(r"(?:port|:)\s*=?\s*(?P<port>\d{2,5})\b")

# سطر بيقول إن الخدمة شغالة على منفذ (بعد محاولة فاشلة أو لا). لازم يكون
# صريح ومقروء من نفس البلوك، مش استنتاج من كلام عام.
_RECOVERY_LINE_PATTERN = re.compile(
    r"^.*?\b(?:listening on|retrying on|started on|serving on)\s+(?P<port>\d{2,5})\s*$",
    re.IGNORECASE | re.MULTILINE,
)


@registry.register(
    ExtractorMetadata(
        extractor_id="port_conflict_docker_extractor",
        version="1.0.0",
        source="docker_output",
        produces_kinds=("address_in_use_error", "port_conflict_recovery"),
        description=(
            "يستخلص رسائل تعارض المنفذ (EADDRINUSE / Address already in "
            "use) من مخرجات Docker، وكمان إشارة التعافي (خدمة شغالة على "
            "منفذ تاني بعد التعارض)."
        ),
    )
)
class PortConflictDockerExtractor(BaseExtractor):
    EXTRACTOR_ID = "port_conflict_docker_extractor"

    def extract(self, context: ExtractionContext) -> List[Observation]:
        observations: List[Observation] = []
        raw_content = context.raw_content

        if not raw_content or not raw_content.strip():
            return observations

        seen_signatures: set[str] = set()

        for match in _NODE_EADDRINUSE_PATTERN.finditer(raw_content):
            port = match.group("port")
            signature = f"node:{port}"
            if signature in seen_signatures:
                continue
            seen_signatures.add(signature)

            observations.append(
                self.build_observation(
                    context=context,
                    kind="address_in_use_error",
                    location=Location(),
                    data={"port": int(port), "language": "node",
                          "pod_crash_required": "false"},
                    raw_reference=match.group(0).strip(),
                )
            )

        for match in _PYTHON_ADDRESS_IN_USE_PATTERN.finditer(raw_content):
            port = self._find_nearby_port(raw_content, match.start())
            signature = f"python:{port if port is not None else match.start()}"
            if signature in seen_signatures:
                continue
            seen_signatures.add(signature)

            data: dict[str, object] = {}
            if port is not None:
                data["port"] = port

            observations.append(
                self.build_observation(
                    context=context,
                    kind="address_in_use_error",
                    location=Location(),
                    data={**(data or {"port": None}), "language": "python",
                          "pod_crash_required": "false"},
                    raw_reference=match.group(0),
                )
            )

        observations.extend(self._recovery_observations(context, raw_content))

        return observations

    def _recovery_observations(
        self, context: ExtractionContext, raw_content: str
    ) -> List[Observation]:
        """
        تعارض منفذ اتعالج: رسالة EADDRINUSE على منفذ P، وبعدها سطر صريح
        بيقول إن الخدمة شغالة على منفذ Q مختلف. ده observation معاكس
        (contradicts) لـRC_port_conflict، مش نوع فشل جديد.

        الشرط حتمي ومحلي: لازم سطر التعافي يكون بعد التعارض في نفس النص،
        والمنفذ مختلف. مفيش استنتاج من كلام عام زي "healthy" لوحده.
        """
        recovered: List[Observation] = []
        conflict_ports: List[int] = []
        for pattern in (_NODE_EADDRINUSE_PATTERN, _PYTHON_ADDRESS_IN_USE_PATTERN):
            for match in pattern.finditer(raw_content):
                port = match.groupdict().get("port")
                if port is not None and port.isdigit():
                    conflict_ports.append(int(port))
                else:
                    nearby = self._find_nearby_port(raw_content, match.start())
                    if nearby is not None:
                        conflict_ports.append(nearby)
        if not conflict_ports:
            return recovered

        seen_pairs: set[tuple[int, int]] = set()
        for match in _RECOVERY_LINE_PATTERN.finditer(raw_content):
            recovered_port = int(match.group("port"))
            earlier = [p for p in conflict_ports if p != recovered_port]
            if not earlier:
                continue
            conflict_port = earlier[0]
            pair = (conflict_port, recovered_port)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            recovered.append(
                self.build_observation(
                    context=context,
                    kind="port_conflict_recovery",
                    location=Location(),
                    data={
                        "port": conflict_port,
                        "recovered_port": recovered_port,
                        "recovered": "true",
                    },
                    raw_reference=match.group(0).strip(),
                )
            )
        return recovered

    @staticmethod
    def _find_nearby_port(raw_content: str, match_start_index: int) -> Optional[int]:
        window_start = max(0, match_start_index - 200)
        preceding_text = raw_content[window_start:match_start_index]

        matches = list(_NEARBY_PORT_PATTERN.finditer(preceding_text))
        if not matches:
            return None

        return int(matches[-1].group("port"))
