"""Fatal Node/Java/Go errors in container output (``docker_output``).

A pattern match alone is not a diagnosis. The error must be the fatal block
that ends the log -- an uncaught Node error followed only by its stack and
the ``Node.js v...`` line, a Java ``Exception in thread`` followed only by
stack frames, a Go ``panic:`` followed only by its goroutine stack, or a
timestamped Go ``log.Fatal`` line as the last line. Anything logged after
the block (a handled error, a comment mentioning the string, an old log)
invalidates it.

Every observation carries ``crash_proven="false"``. It only becomes evidence
after ``evidence.correlation.correlate_fatal_exception`` proves the pod died
with the exit code this runtime uses for an uncaught fatal error (1, except
Go panics, which exit 2), mirroring FT009/FT010 for Python.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from extractors.base import BaseExtractor, Location
from extractors.registry import ExtractorMetadata, registry

_NODE_ERROR = re.compile(
    r"^Error: (?:Cannot find module '(?P<module>[^']+)'"
    r"|connect ECONNREFUSED (?P<target>\S+)"
    r"|EACCES: permission denied, open '(?P<path>[^']+)')$"
)
_NODE_TAIL_LINE = re.compile(
    r"^(?:\s+at .+|Require stack:|- .+|Emitted 'error' event .+"
    r"|\s{2}\w+: .+|\}|\s*)$"
)
_NODE_VERSION = re.compile(r"^Node\.js v\d+\.\d+\.\d+$")

_JAVA_ERROR = re.compile(
    r'^Exception in thread "[^"]+" (?P<exception>java\.lang\.ClassNotFoundException'
    r"|java\.lang\.NoClassDefFoundError|java\.net\.BindException"
    r"|java\.net\.ConnectException|java\.io\.FileNotFoundException"
    r"|java\.lang\.IllegalStateException"
    r"|java\.lang\.IllegalArgumentException): (?P<detail>.+)$"
)
_JAVA_TAIL_LINE = re.compile(
    r"^(?:\s+at \S+\(.*\)|Caused by: .+|\s+\.\.\. \d+ more)$"
)
_JAVA_CLASS = re.compile(r"^[\w.$/]+$")

_GO_PANIC = re.compile(
    r"^panic: (?:open (?P<path>.+?): permission denied"
    r"|listen tcp (?P<addr>\S*?): bind: address already in use"
    r"|dial tcp (?P<target>\S+): connect: connection refused)$"
)
_GO_STACK_LINE = re.compile(
    r"^(?:goroutine \d+ \[.*\]:|created by .+|\[signal .+|\S+\(.*\)|\t.+:\d+.*|\s*)$"
)
_GO_LOG_REFUSED = re.compile(
    r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} dial tcp (?P<target>\S+)"
    r": connect: connection refused$"
)

# Explicit missing-env wording only: the message must say a required
# environment variable is missing/not set AND name it. Ambiguous crashes
# (NullPointerException, TypeError on undefined, panic on empty/nil) carry
# no such message and never match. Only the variable NAME is captured;
# a value is never read or stored.
_ENV_NAME = r"['`\"]?([A-Z][A-Z0-9_]{1,63})['`\"]?"
_ENV_MESSAGE_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    r"^missing required environment variable[: ]\s*" + _ENV_NAME + r"\.?$",
    r"^missing environment variable[: ]\s*" + _ENV_NAME + r"\.?$",
    r"^missing required env var[: ]\s*" + _ENV_NAME + r"\.?$",
    r"^required environment variable " + _ENV_NAME +
    r" (?:is )?(?:not set|missing|unset)\.?$",
    r"^environment variable " + _ENV_NAME +
    r" is required but (?:is )?not set\.?$",
))
_NODE_ENV_ERROR = re.compile(r"^Error: (?P<detail>.+)$")
_GO_PANIC_DETAIL = re.compile(r"^panic: (?P<detail>.+)$")
_GO_LOG_DETAIL = re.compile(
    r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} (?P<detail>.+)$")


def _env_variable(message: str) -> Optional[str]:
    for pattern in _ENV_MESSAGE_PATTERNS:
        match = pattern.match(message.strip())
        if match:
            return match.group(1)
    return None


def _env_data(variable: str, language: str, exit_code: str) -> dict:
    # Deliberately no context_kind: CR006 (docker_output key_error) requires
    # context_kind production/test_failed and must not fire without pod
    # proof. CR022 classifies this evidence only when crash_proven is true.
    return {"variable": variable, "lookup_kind": "env_lookup",
            "lookup_evidence": "explicit_missing_env_message",
            "language": language, "error_code": "missing_required_env",
            "crash_proven": "false", "fatal_exit_code": exit_code}

# (kind, data) for one validated fatal block.
_Candidate = Tuple[str, dict, int, str]


def _node_candidate(lines: List[str], index: int) -> Optional[_Candidate]:
    match = _NODE_ERROR.match(lines[index])
    env_variable = None
    if not match:
        env_match = _NODE_ENV_ERROR.match(lines[index])
        env_variable = _env_variable(env_match["detail"]) if env_match else None
        if not env_variable:
            return None
    tail = lines[index + 1:]
    while tail and not tail[-1].strip():
        tail.pop()
    if not tail or not _NODE_VERSION.match(tail[-1]):
        return None
    if not any(line.startswith("    at ") for line in tail):
        return None
    if not all(_NODE_TAIL_LINE.match(line) for line in tail[:-1]):
        return None
    if env_variable:
        return ("key_error", _env_data(env_variable, "node", "1"),
                index + 1, lines[index])
    if match["module"]:
        kind, code = "module_not_found_error", "MODULE_NOT_FOUND"
        data = {"module": match["module"]}
    elif match["target"]:
        kind, code = "fatal_exception", "ECONNREFUSED"
        data = {"exception": "ConnectionRefusedError", "target": match["target"]}
    else:
        kind, code = "fatal_exception", "EACCES"
        data = {"exception": "PermissionError", "path": match["path"]}
    if f"  code: '{code}'," not in tail:
        return None
    data.update(language="node", error_code=code,
                crash_proven="false", fatal_exit_code="1")
    return kind, data, index + 1, lines[index]


def _java_candidate(lines: List[str], index: int) -> Optional[_Candidate]:
    match = _JAVA_ERROR.match(lines[index])
    if not match:
        return None
    exception, detail = match["exception"], match["detail"]
    simple = exception.rsplit(".", 1)[-1]
    if simple in ("ClassNotFoundException", "NoClassDefFoundError"):
        if not _JAVA_CLASS.match(detail):
            return None
        kind = "module_not_found_error"
        data = {"module": detail}
    elif simple == "BindException":
        if not re.fullmatch(r"Address (?:already )?in use", detail):
            return None
        kind = "address_in_use_error"
        data = {"port": None, "pod_crash_required": "true"}
    elif simple == "ConnectException":
        if not re.fullmatch(r"Connection refused(?: \(.+\))?", detail):
            return None
        kind = "fatal_exception"
        data = {"exception": "ConnectionRefusedError"}
    elif simple in ("IllegalStateException", "IllegalArgumentException"):
        variable = _env_variable(detail)
        if not variable:
            return None
        kind = "key_error"
        data = _env_data(variable, "java", "1")
        tail = [line for line in lines[index + 1:] if line.strip()]
        if not tail or not any(line.lstrip().startswith("at ") for line in tail):
            return None
        if not all(_JAVA_TAIL_LINE.match(line) for line in tail):
            return None
        return kind, data, index + 1, lines[index]
    else:  # FileNotFoundException is permission only with this exact suffix.
        if not detail.endswith(" (Permission denied)"):
            return None
        kind = "fatal_exception"
        data = {"exception": "PermissionError",
                "path": detail[: -len(" (Permission denied)")]}
    tail = [line for line in lines[index + 1:] if line.strip()]
    if not tail or not any(line.lstrip().startswith("at ") for line in tail):
        return None
    if not all(_JAVA_TAIL_LINE.match(line) for line in tail):
        return None
    data.update(language="java", error_code=simple,
                crash_proven="false", fatal_exit_code="1")
    return kind, data, index + 1, lines[index]


def _go_candidate(lines: List[str], index: int) -> Optional[_Candidate]:
    match = _GO_PANIC.match(lines[index])
    if match:
        tail = lines[index + 1:]
        if not any(line.startswith("goroutine ") for line in tail):
            return None
        if not all(_GO_STACK_LINE.match(line) for line in tail):
            return None
        if match["path"]:
            kind = "fatal_exception"
            data = {"exception": "PermissionError", "path": match["path"],
                    "error_code": "permission_denied"}
        elif match["addr"] is not None:
            port = match["addr"].rsplit(":", 1)[-1]
            kind = "address_in_use_error"
            data = {"port": int(port) if port.isdigit() else None,
                    "pod_crash_required": "true",
                    "error_code": "address_already_in_use"}
        else:
            kind = "fatal_exception"
            data = {"exception": "ConnectionRefusedError",
                    "target": match["target"], "error_code": "connection_refused"}
        data.update(language="go", crash_proven="false", fatal_exit_code="2")
        return kind, data, index + 1, lines[index]
    panic_match = _GO_PANIC_DETAIL.match(lines[index])
    if panic_match:
        variable = _env_variable(panic_match["detail"])
        if variable:
            tail = lines[index + 1:]
            if not any(line.startswith("goroutine ") for line in tail):
                return None
            if not all(_GO_STACK_LINE.match(line) for line in tail):
                return None
            return ("key_error", _env_data(variable, "go", "2"),
                    index + 1, lines[index])
    match = _GO_LOG_REFUSED.match(lines[index])
    if match and all(not line.strip() for line in lines[index + 1:]):
        data = {"exception": "ConnectionRefusedError", "target": match["target"],
                "language": "go", "error_code": "connection_refused",
                "crash_proven": "false", "fatal_exit_code": "1"}
        return "fatal_exception", data, index + 1, lines[index]
    log_match = _GO_LOG_DETAIL.match(lines[index])
    if log_match and all(not line.strip() for line in lines[index + 1:]):
        variable = _env_variable(log_match["detail"])
        if variable:
            return ("key_error", _env_data(variable, "go", "1"),
                    index + 1, lines[index])
    return None


def _finder_for_line(line: str):
    """The only finder whose anchored patterns can match this line.

    Node: ^Error: ...  Java: ^Exception in thread "..."
    Go: ^panic: ... or a YYYY/MM/DD HH:MM:SS timestamp (log.Fatal /
    refused); the slash shape is a necessary condition for the
    timestamp patterns. Anything else provably matches no finder.
    """
    if line.startswith("Error: "):
        return _node_candidate
    if line.startswith('Exception in thread "'):
        return _java_candidate
    if line.startswith("panic: "):
        return _go_candidate
    if len(line) > 10 and line[4] == "/" and line[7] == "/":
        return _go_candidate
    return None


@registry.register(ExtractorMetadata(
    extractor_id="language_fatal_docker_extractor", version="1.1.0",
    source="docker_output",
    produces_kinds=("module_not_found_error", "address_in_use_error",
                    "fatal_exception", "key_error"),
    description="Uncaught Node/Java/Go fatal errors ending a container log; "
                "diagnosis still requires the crashed pod as proof."))
class LanguageFatalDockerExtractor(BaseExtractor):
    EXTRACTOR_ID = "language_fatal_docker_extractor"

    def extract(self, context):
        lines = context.raw_content.rstrip().splitlines()
        candidates = []
        for index in range(len(lines)):
            # Wave 5c gate: every finder pattern is anchored, so a line
            # can only match the finder whose literal prefix it starts
            # with. Prefixes are disjoint; candidate order and the
            # two-validated-blocks abstention are unchanged.
            finder = _finder_for_line(lines[index])
            if finder is None:
                continue
            candidate = finder(lines, index)
            if candidate:
                candidates.append(candidate)
        # One process dies once. Two validated fatal blocks mean concatenated
        # logs from more than one run, which this evidence cannot attribute.
        if len(candidates) != 1:
            return []
        kind, data, line_number, raw = candidates[0]
        return [self.build_observation(
            context=context, kind=kind, location=Location(line=line_number),
            data=data, raw_reference=raw[:300])]
