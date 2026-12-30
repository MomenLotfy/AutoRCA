"""Explicit cross-source correlation: same container ID and a bounded time gap."""
from __future__ import annotations

import re
from dataclasses import replace

# The kernel kill must precede the container's exit by at most this long.
MAX_OOM_TO_EXIT_SECONDS = 5.0


def correlate_container_oom(observations):
    result = list(observations)
    kernel = [i for i, o in enumerate(result) if o.kind == "kernel_memcg_oom"]
    for index, exit_ in enumerate(result):
        if exit_.kind != "container_exit":
            continue
        for k in kernel:
            oom = result[k]
            gap = exit_.data["time"] - oom.data["time"]
            started = exit_.data["started"]
            if (oom.data["container_id"] == exit_.data["container_id"]
                    and 0 <= gap <= MAX_OOM_TO_EXIT_SECONDS
                    and (started is None or oom.data["time"] >= started)
                    and oom.data["matched_exit"] == "false"):
                result[index] = replace(exit_, data={**exit_.data, "memcg_oom_proven": "true"})
                result[k] = replace(oom, data={**oom.data, "matched_exit": "true"})
                break
    return result


# CPython 3.11+ freezes os, so its frames carry no source line. The only
# __getitem__ in os is the environment mapping's.
_FROZEN_ENV_FRAME = re.compile(r'File "<frozen os>", line \d+, in __getitem__\s*$')


def correlate_env_crash(observations, traceback_text):
    """Prove a missing env var from a pod crash (ADR 0017). All must hold:

    the pod has exactly one abnormal termination, exit 1 with reason Error; the
    KeyError is the last line of the log (uncaught); and the lookup is os.environ.
    """
    result = list(observations)
    ended = [o for o in result if o.kind == "k8s_termination"]
    lines = (traceback_text or "").rstrip().splitlines()
    if (len(ended) != 1 or len(lines) < 2 or ended[0].data["exit_code"] != "1"
            or ended[0].data["reason"] != "Error"):
        return result
    frozen = bool(_FROZEN_ENV_FRAME.search(lines[-2]))
    for index, item in enumerate(result):
        if item.kind != "key_error" or item.source != "traceback":
            continue
        if lines[-1].strip() != str(item.raw_reference).strip():
            continue
        if item.data["context_kind"] != "unknown":
            continue
        if item.data["lookup_kind"] == "env_lookup" or (
                frozen and item.data["lookup_evidence"] == "no_source_line"):
            result[index] = replace(item, data={
                **item.data, "lookup_kind": "env_lookup",
                "lookup_evidence": "pod_crash_env_lookup", "context_kind": "production"})
    return result


def correlate_fatal_exception(observations):
    """A fatal log block ends the process only if the pod shows it.

    Exactly one abnormal termination, reason Error, and the exit code the
    runtime uses for an uncaught fatal error: 1 by default (Python, Node,
    Java, Go log.Fatal), 2 for a Go panic, recorded on the observation as
    ``fatal_exit_code`` by the extractor that produced it.
    """
    ended = [o for o in observations if o.kind == "k8s_termination"]
    if len(ended) != 1 or ended[0].data["reason"] != "Error":
        return list(observations)
    exit_code = ended[0].data["exit_code"]
    def proven(o):
        data = {**o.data, "crash_proven": "true"}
        if o.kind == "key_error":
            # ADR 0017 precedent: the crashed pod is the proven context
            # RC_missing_env sufficiency requires.
            data["context_kind"] = "production"
        return replace(o, data=data)
    return [proven(o)
            if o.data.get("crash_proven") == "false"
            and exit_code == str(o.data.get("fatal_exit_code", "1")) else o
            for o in observations]
