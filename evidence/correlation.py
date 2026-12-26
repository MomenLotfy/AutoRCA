"""Explicit cross-source correlation: same container ID and a bounded time gap."""
from __future__ import annotations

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
