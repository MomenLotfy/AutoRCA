from __future__ import annotations

import re
from typing import List

from extractors.base import BaseExtractor, ExtractionContext, Location, Observation
from extractors.registry import ExtractorMetadata, registry

_KEY_ERROR_PATTERN = re.compile(
    r"KeyError:\s*(?:['\"](?P<key_quoted>[A-Za-z_][A-Za-z0-9_]*)['\"]"
    r"|(?P<key_bare>[A-Za-z_][A-Za-z0-9_]*))"
)

_TRACEBACK_HEADER = "Traceback (most recent call last)"

# إطارات المكتبات (stdlib / site-packages / إطارات داخلية) مش مكان الخطأ في
# تطبيق المستخدم، فمينفعش تتسجل كموقع الـ KeyError.
_LIBRARY_FRAME_PATTERN = re.compile(
    r"(site-packages|dist-packages|/lib/python|/lib64/python|<frozen|<string)"
)

_TRACEBACK_FRAME_PATTERN = re.compile(
    r'File\s+"(?P<file>[^"]+)",\s+line\s+(?P<line>\d+)'
)


@registry.register(
    ExtractorMetadata(
        extractor_id="missing_env_traceback_extractor",
        version="1.0.0",
        source="traceback",
        produces_kinds=("key_error",),
        description=(
            "يستخلص KeyError من نص الـ traceback مباشرة، ويربطه بآخر إطار "
            "تطبيقي (file, line) في نفس الـ traceback block: إطارات "
            "site-packages وstdlib مش مكان الخطأ، فبتتخطى."
        ),
    )
)
class MissingEnvTracebackExtractor(BaseExtractor):
    EXTRACTOR_ID = "missing_env_traceback_extractor"

    def extract(self, context: ExtractionContext) -> List[Observation]:
        observations: List[Observation] = []
        raw_content = context.raw_content

        if not raw_content or not raw_content.strip():
            return observations

        seen_keys: set[str] = set()

        for match in _KEY_ERROR_PATTERN.finditer(raw_content):
            key = match.group("key_quoted") or match.group("key_bare")
            if key is None or key in seen_keys:
                continue
            seen_keys.add(key)

            file_name, line_number = self._find_nearest_frame(raw_content, match.start())

            observations.append(
                self.build_observation(
                    context=context,
                    kind="key_error",
                    location=Location(file=file_name, line=line_number),
                    data={"key": key},
                    raw_reference=match.group(0),
                )
            )

        return observations

    @staticmethod
    def _find_nearest_frame(raw_content: str, match_start_index: int):
        preceding_text = raw_content[:match_start_index]
        frames = list(_TRACEBACK_FRAME_PATTERN.finditer(preceding_text))
        if not frames:
            return None, None

        # الإطارات بتتحصر في الـ traceback block الأخير قبل الخطأ، عشان
        # tracebacks متسلسلة أو لوج فيه أكتر من تشغيل ميتلخبطوش.
        block_start = preceding_text.rfind(_TRACEBACK_HEADER)
        scoped_text = preceding_text[block_start:] if block_start != -1 else preceding_text
        scoped_frames = list(_TRACEBACK_FRAME_PATTERN.finditer(scoped_text))
        if not scoped_frames:
            scoped_frames = frames

        # آخر إطار تطبيقي هو أقرب مكان للخطأ في كود المستخدم. لو كل الإطارات
        # مكتبات، بنرجع لآخر إطار زي السلوك القديم بدل ما نسيب الموقع فاضي.
        application_frames = [
            frame
            for frame in scoped_frames
            if not _LIBRARY_FRAME_PATTERN.search(frame.group("file"))
        ]
        chosen_frame = application_frames[-1] if application_frames else scoped_frames[-1]
        return chosen_frame.group("file"), int(chosen_frame.group("line"))


@registry.register(
    ExtractorMetadata(
        extractor_id="missing_env_docker_output_extractor",
        version="1.0.0",
        source="docker_output",
        produces_kinds=("key_error",),
        description=(
            "يستخلص KeyError من مخرجات Docker (مثل stdout/stderr من "
            "uvicorn) لأن traceback التطبيق يظهر داخل سجل الـ container."
        ),
    )
)
class MissingEnvDockerOutputExtractor(MissingEnvTracebackExtractor):
    EXTRACTOR_ID = "missing_env_docker_output_extractor"


@registry.register(
    ExtractorMetadata(
        extractor_id="missing_env_ci_log_extractor",
        version="1.0.0",
        source="ci_log",
        produces_kinds=("key_error",),
        description=(
            "يستخلص KeyError من سجل CI (مثل GitHub Actions log) لأن "
            "traceback التطبيق قد يظهر داخل خطوة CI بدل traceback مباشر."
        ),
    )
)
class MissingEnvCILogExtractor(MissingEnvTracebackExtractor):
    EXTRACTOR_ID = "missing_env_ci_log_extractor"
