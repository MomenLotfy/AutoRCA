"""Reference implementation of the REVISED Sprint 6 contract (R1-R7).

Lives only in /tmp/exp3, never in the repository. Used to re-measure the corpus
under the revised contract.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from extractors.base import BaseExtractor, ExtractionContext, Location, Observation
from extractors.frame_paths import is_library_frame
from extractors.registry import ExtractorMetadata, registry

# --- Key extraction (R4): declared grammar, no over-claims ------------------
# Quoted keys: any content except the quote itself or a newline; backslash is
# kept raw (see contract: data["key"] is the raw printed form).
# Bare keys: identifiers only. Non-identifier bare keys (KeyError: 3,
# KeyError: None, KeyError: ('a',)) are OUT OF SCOPE and produce no observation.
_KEY_ERROR_PATTERN = re.compile(
    r"KeyError:\s*(?:'(?P<key_sq>[^'\n]*)'"
    r'|"(?P<key_dq>[^"\n]*)"'
    r"|(?P<key_bare>[A-Za-z_][A-Za-z0-9_]*))"
)

_TRACEBACK_HEADER = "Traceback (most recent call last)"
_FAILURES_SECTION = "=== FAILURES ==="
_CAPTURED_LOG = "Captured log call"

_TRACEBACK_FRAME_PATTERN = re.compile(
    r'File\s+"(?P<file>[^"]+)",\s+line\s+(?P<line>\d+)(?:,\s+in\s+(?P<func>\S+))?'
)
_PYTEST_FRAME = re.compile(r"(?P<file>[^\s:]*\.py):(?P<line>\d+):\s+in\s+(?P<func>[^\s]+)")

# --- E1: operation-specific direct os.environ subscript --------------------
_ENV_SUBSCRIPT = re.compile(
    r"os\.environ\s*\[\s*(?P<index>'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|[^\]\n]*)\]"
)
_ANY_SUBSCRIPT = re.compile(r"\[(?P<index>[^\]\n]*)\]")

# --- E2: stdlib os module __getitem__ body ---------------------------------
_ENV_RAISE_LINE = re.compile(r"raise\s+KeyError\s*\(\s*key\s*\)")
_ENV_MODULE_FILES = ("os.py", "<frozen os>", "<frozen os.py>")

# --- M1: mapping-style access ---------------------------------------------
_MAPPING_CALL = re.compile(r"\.(?:get|pop|setdefault)\s*\(")

# --- Context --------------------------------------------------------------
_ASSERT_STATEMENT = re.compile(r"(?<![\w.])assert\s")
_PYTEST_SECTION = re.compile(r"^_+ (?P<name>[^_\n]+?) _+$", re.MULTILINE)
_PER_TEST_RESULT = re.compile(
    r"(?P<node>[^\s:]+\.py::[^\s]+)\s+(?P<outcome>PASSED|FAILED|ERROR)\b"
)
_RUN_FAILED = re.compile(r"\b(\d+)\s+(?:failed|error|errors)\b")
_RUN_PASSED = re.compile(r"\b(\d+)\s+passed\b")
_UNITTEST_RAN = re.compile(r"\bRan (\d+) tests?\b")

# R1: positive runtime-failure markers only, and only when they are attributable
# to the same emitting process as the diagnostic block. Nothing here is a
# test-framework marker.
_STARTUP_FAILURE = "Application startup failed"
_EXIT_WITH_CODE = re.compile(r"^(?P<label>[A-Za-z0-9_.\-]+)\s+exited with code \d+\b")

# بادئة سطر اللوج: <label>  |   أو  <timestamp>Z
_LOG_PREFIX = re.compile(r"^(?P<label>[A-Za-z0-9_.\-]+)\s+\|\s")
_CI_PREFIX = re.compile(r"^(?P<label>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+")

_TEST_EVIDENCE = (_PYTEST_SECTION, _PER_TEST_RESULT, _RUN_FAILED, _RUN_PASSED, _UNITTEST_RAN)


def _is_env_module_frame(file_name: Optional[str]) -> bool:
    if not file_name:
        return False
    normalised = file_name.replace("\\", "/")
    if normalised in _ENV_MODULE_FILES:
        return True
    if normalised.rsplit("/", 1)[-1] != "os.py":
        return False
    return is_library_frame(file_name)


def _strip_quotes(index: str) -> Tuple[str, bool]:
    text = index.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1], True
    return text, False


def _line_label(line: str):
    match = _LOG_PREFIX.match(line) or _CI_PREFIX.match(line)
    return match.group("label") if match else None


def _block_label(preceding: str, block_start: int):
    """بادئة السطر اللي فيه header البلوك (مش أول سطر في البلوك المقتطع)."""
    if block_start < 0:
        return None
    line_start = preceding.rfind("\n", 0, block_start) + 1
    line_end = preceding.find("\n", block_start)
    line = preceding[line_start:] if line_end == -1 else preceding[line_start:line_end]
    return _line_label(line)


def _attributed_production_marker(window: str, block_label) -> bool:
    """علامة إنهاء عملية بتربطها نفس البادئة بالبلوك التشخيصي."""
    for line in window.splitlines():
        if _STARTUP_FAILURE in line:
            label = _line_label(line)
            if block_label is None and label is None:
                return True
            if block_label is not None and label == block_label:
                return True
        exit_match = _EXIT_WITH_CODE.match(line.strip())
        if exit_match:
            # خروج عملية بيحتاج إسناد صريح لنفس العملية، مش أي subprocess.
            if block_label is not None and exit_match.group("label") == block_label:
                return True
    return False


def _block_start(text: str) -> int:
    start = text.rfind(_TRACEBACK_HEADER)
    failures = text.rfind(_FAILURES_SECTION)
    if failures > start:
        start = failures
    for section in _PYTEST_SECTION.finditer(text):
        if section.start() > start:
            start = section.start()
    return start


def _scan_frames(block: str) -> List[Dict[str, object]]:
    lines = block.splitlines()
    frames: List[Dict[str, object]] = []
    for index, raw_line in enumerate(lines):
        line = raw_line.strip()
        python_frame = _TRACEBACK_FRAME_PATTERN.search(line)
        pytest_frame = None if python_frame else _PYTEST_FRAME.search(line)
        if not python_frame and not pytest_frame:
            continue
        match = python_frame or pytest_frame
        frame: Dict[str, object] = {
            "file": match.group("file"),
            "line": int(match.group("line")),
            "func": match.group("func") if "func" in match.groupdict() else None,
            "snippet": "",
        }
        for offset in range(index + 1, min(index + 4, len(lines))):
            candidate = lines[offset].strip()
            if not candidate:
                continue
            if (
                _TRACEBACK_FRAME_PATTERN.search(candidate)
                or _PYTEST_FRAME.search(candidate)
                or candidate.startswith(("Traceback", "During handling", "KeyError", "E   ", "===", "---", "___"))
            ):
                break
            frame["snippet"] = candidate
            break
        frames.append(frame)
    return frames


def _e1_operation_specific(snippet: str, key: str) -> str:
    """Direct os.environ subscript whose failing lookup is the one that raised.

    "yes" | "no" | "ambiguous" — الغموض لما يكون نفس المفتاح تحت أكتر من
    subscript في نفس السطر، فمش ممكن نحدد العملية اللي رمت.
    """
    env_matches = list(_ENV_SUBSCRIPT.finditer(snippet))
    if not env_matches:
        return "no"

    # any literal index on the line equal to the raised key on a NON-env target
    # makes the attribution ambiguous.
    for match in _ANY_SUBSCRIPT.finditer(snippet):
        raw, is_literal = _strip_quotes(match.group("index"))
        if not is_literal or raw != key:
            continue
        # is this subscript the env one?
        if not _ENV_SUBSCRIPT.match(snippet, match.start() - len("os.environ")):
            start = match.start()
            window = snippet[max(0, start - 20):start]
            if "os.environ" not in window:
                return "ambiguous"

    for match in env_matches:
        raw, is_literal = _strip_quotes(match.group("index"))
        if is_literal and raw == key:
            return "yes"

    # non-literal index (os.environ[name]): only conclusive when it is the sole
    # subscript on the line.
    if len(list(_ANY_SUBSCRIPT.finditer(snippet))) == 1:
        return "yes"
    return "no"


def _attribute_lookup(frames: List[Dict[str, object]], chosen: Optional[Dict[str, object]],
                      key: str) -> Tuple[str, str]:
    # E2 first: it proves the operation regardless of names or aliases.
    for frame in frames:
        if frame.get("func") != "__getitem__":
            continue
        if not _is_env_module_frame(str(frame.get("file") or "")):
            continue
        if _ENV_RAISE_LINE.search(str(frame.get("snippet") or "")):
            return "env_lookup", "env_module_getitem_raise"

    for frame in frames:
        if is_library_frame(str(frame.get("file") or "")):
            continue
        verdict = _e1_operation_specific(str(frame.get("snippet") or ""), key)
        if verdict == "yes":
            return "env_lookup", "env_source_operation"
        if verdict == "ambiguous":
            return "unknown", "ambiguous_subscripts"

    snippet = str((chosen or {}).get("snippet") or "")
    if snippet and (_ANY_SUBSCRIPT.search(snippet) or _MAPPING_CALL.search(snippet)):
        return "mapping_access", "non_env_subscript"
    return "unknown", "no_source_line"


def _owner_of_block(block: str, preceding: str,
                    frames: List[Dict[str, object]]) -> Tuple[Optional[str], Optional[str], bool]:
    sections = list(_PYTEST_SECTION.finditer(block))
    owner = sections[-1].group("name").strip() if sections else None
    from_frame = False
    if owner is None:
        for frame in reversed(frames):
            func = str(frame.get("func") or "")
            if func.startswith("test_"):
                owner, from_frame = func, True
                break
    if owner is None:
        results = list(_PER_TEST_RESULT.finditer(preceding))
        if results:
            last = results[-1]
            return last.group("node"), last.group("outcome"), False
        return None, None, False
    for result in _PER_TEST_RESULT.finditer(preceding):
        if result.group("node").endswith("::" + owner) or owner in result.group("node"):
            return owner, result.group("outcome"), from_frame
    return owner, None, from_frame


def _context_kind(block: str, window: str, preceding: str, frames: List[Dict[str, object]],
                  chosen: Optional[Dict[str, object]], block_label=None) -> str:
    snippet = str((chosen or {}).get("snippet") or "")
    if snippet and _ASSERT_STATEMENT.search(snippet):
        return "assertion"

    has_test_evidence = any(p.search(window) for p in _TEST_EVIDENCE) or _CAPTURED_LOG in window

    if has_test_evidence:
        owner, outcome, from_frame = _owner_of_block(block, preceding, frames)
        if outcome == "PASSED":
            return "test_passed_echo"
        if outcome in ("FAILED", "ERROR"):
            return "test_failed"
        failed_count = _RUN_FAILED.search(window)
        if from_frame and failed_count and int(failed_count.group(1)) == 1:
            return "test_failed"
        if _CAPTURED_LOG in block and outcome is None and not failed_count:
            return "test_passed_echo"
        if _FAILURES_SECTION in block and failed_count:
            return "test_failed"
        return "unknown"

    # R1: no test evidence is NOT production. Production needs a positive
    # runtime-failure marker attributable to this block's process.
    if _attributed_production_marker(window, block_label):
        return "production"
    return "unknown"


@registry.register(
    ExtractorMetadata(
        extractor_id="missing_env_traceback_extractor",
        version="2.0.0",
        source="traceback",
        produces_kinds=("key_error",),
        description=(
            "يستخلص KeyError من نص الـ traceback، ويربطه بآخر إطار تطبيقي في نفس "
            "البلوك، وبيسجّل lookup_kind وcontext_kind من أدلة إيجابية في نفس البلوك."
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

        seen: set = set()

        for match in _KEY_ERROR_PATTERN.finditer(raw_content):
            key = match.group("key_sq")
            if key is None:
                key = match.group("key_dq")
            if key is None:
                key = match.group("key_bare")
            if key is None:
                continue

            file_name, line_number = self._find_nearest_frame(raw_content, match.start())

            preceding = raw_content[: match.start()]
            block_start = _block_start(preceding)
            block = preceding[block_start:] if block_start != -1 else preceding
            frames = _scan_frames(block)
            chosen = self._chosen_frame(frames, file_name, line_number)

            following = raw_content[match.start():].splitlines()
            next_start = _block_start(raw_content[match.start():])
            tail = following[1:13] if next_start == -1 else raw_content[match.start():match.start() + next_start].splitlines()[1:13]
            window = block + "\n" + "\n".join(tail)

            lookup_kind, evidence = _attribute_lookup(frames, chosen, key)
            context_kind = _context_kind(block, window, preceding, frames, chosen,
                                         _block_label(preceding, block_start))

            identity = (key, block_start, lookup_kind)
            if identity in seen:
                continue
            seen.add(identity)

            observations.append(
                self.build_observation(
                    context=context,
                    kind="key_error",
                    location=Location(file=file_name, line=line_number),
                    data={
                        "key": key,
                        "lookup_kind": lookup_kind,
                        "lookup_evidence": evidence,
                        "context_kind": context_kind,
                    },
                    raw_reference=match.group(0),
                )
            )

        return observations

    @staticmethod
    def _chosen_frame(frames: List[Dict[str, object]], file_name, line_number):
        for frame in frames:
            if frame.get("file") == file_name and frame.get("line") == line_number:
                return frame
        return frames[-1] if frames else None

    @staticmethod
    def _find_nearest_frame(raw_content: str, match_start_index: int):
        preceding_text = raw_content[:match_start_index]
        frames = list(_TRACEBACK_FRAME_PATTERN.finditer(preceding_text))
        if not frames:
            return None, None
        block_start = preceding_text.rfind(_TRACEBACK_HEADER)
        scoped_text = preceding_text[block_start:] if block_start != -1 else preceding_text
        scoped_frames = list(_TRACEBACK_FRAME_PATTERN.finditer(scoped_text))
        if not scoped_frames:
            scoped_frames = frames
        application_frames = [
            frame for frame in scoped_frames if not is_library_frame(frame.group("file"))
        ]
        chosen_frame = application_frames[-1] if application_frames else scoped_frames[-1]
        return chosen_frame.group("file"), int(chosen_frame.group("line"))


@registry.register(
    ExtractorMetadata(
        extractor_id="missing_env_docker_output_extractor",
        version="2.0.0",
        source="docker_output",
        produces_kinds=("key_error",),
        description="يستخلص KeyError من مخرجات Docker.",
    )
)
class MissingEnvDockerOutputExtractor(MissingEnvTracebackExtractor):
    EXTRACTOR_ID = "missing_env_docker_output_extractor"


@registry.register(
    ExtractorMetadata(
        extractor_id="missing_env_ci_log_extractor",
        version="2.0.0",
        source="ci_log",
        produces_kinds=("key_error",),
        description="يستخلص KeyError من سجل CI.",
    )
)
class MissingEnvCILogExtractor(MissingEnvTracebackExtractor):
    EXTRACTOR_ID = "missing_env_ci_log_extractor"
