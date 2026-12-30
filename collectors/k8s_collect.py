"""Collect one pod's evidence with the user's kubectl (get and logs only) and analyze it.

    python -m collectors.k8s_collect <pod> -n <namespace> [--context C] [--repo APP]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cli.main import main as autorca
from redaction import redact_text

ROOT = Path(__file__).resolve().parents[1]
_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")


def _name(value: str) -> str:
    if not _NAME.fullmatch(value):
        raise argparse.ArgumentTypeError("not a valid Kubernetes name")
    return value


def _kubectl(context, *args):
    command = ["kubectl"] + ([f"--context={context}"] if context else []) + list(args)
    return subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=30)


def sanitize(pod: dict) -> dict:
    """Drop the places secrets usually live before anything is written to disk."""
    for key in ("annotations", "managedFields"):
        pod.get("metadata", {}).pop(key, None)
    for group in ("containers", "initContainers", "ephemeralContainers"):
        for container in pod.get("spec", {}).get(group, []):
            for key in ("env", "envFrom", "command", "args"):
                container.pop(key, None)
    return pod


def failing_containers(pod: dict) -> list:
    status = pod.get("status", {})
    return [c["name"] for c in status.get("initContainerStatuses", []) + status.get("containerStatuses", [])
            if c.get("restartCount", 0) or c.get("state", {}).get("terminated", {}).get("exitCode", 0)]


def events_of(pod_name, namespace, context) -> dict:
    """The pod's events, reduced to the fields used and redacted."""
    got = _kubectl(context, "get", "events", f"--namespace={namespace}",
                   f"--field-selector=involvedObject.name={pod_name}", "-o", "json")
    items = []
    if got.returncode == 0:
        document = json.loads(got.stdout)
        if document.get("kind") == "List":
            for event in document["items"]:
                about = event.get("involvedObject", {})
                items.append({
                    "type": event.get("type"), "reason": event.get("reason"),
                    "message": redact_text(str(event.get("message", ""))),
                    "involvedObject": {k: about.get(k) for k in ("kind", "name", "namespace", "fieldPath") if about.get(k)}})
    return {"kind": "List", "items": items}


# kubectl logs --previous exits 0 with this exact line when the previous
# container instance's log file is already gone. It is not evidence and
# must never be saved as a log. Whole-stdout full match only, so a real
# log that merely mentions the phrase is kept verbatim.
_LOG_SENTINEL = re.compile(
    r"unable to retrieve container logs for (?:docker|containerd|cri-o)://\S+\.?")


def _usable_log(done) -> bool:
    """A log fetch counts only if it succeeded and brought back real text."""
    return (done.returncode == 0 and bool(done.stdout.strip())
            and not _LOG_SENTINEL.fullmatch(done.stdout.strip()))


def collect(pod_name, namespace, context, out: Path) -> list:
    """Write the evidence files and return the matching analyze flags."""
    got = _kubectl(context, "get", "pod", pod_name, f"--namespace={namespace}", "-o", "json")
    if got.returncode != 0:
        raise RuntimeError(redact_text(got.stderr.strip()) or "kubectl get pod failed")
    pod = sanitize(json.loads(got.stdout))
    (out / "pod.json").write_text(json.dumps(pod, indent=2), encoding="utf-8")
    flags = [f"--k8s-pod={out / 'pod.json'}"]

    events = events_of(pod_name, namespace, context)
    if events["items"]:
        (out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf-8")
        flags.append(f"--k8s-events={out / 'events.json'}")

    logs = []
    for container in failing_containers(pod):
        base = ("logs", pod_name, f"--namespace={namespace}", f"--container={container}", "--tail=500")
        done = _kubectl(context, *base, "--previous")
        if not _usable_log(done):
            done = _kubectl(context, *base)
        if _usable_log(done):
            logs.append(done.stdout)
    text = redact_text("\n".join(logs))
    if text.strip():
        (out / "previous.log").write_text(text, encoding="utf-8")
        # One log, one source: feeding it twice would count the same fact twice.
        # Port conflicts are read from container output, even when Python prints a traceback.
        python_error = ("Traceback (most recent call last)" in text
                        and "[Errno 98]" not in text)
        flag = "--traceback" if python_error else "--docker-log"
        flags.append(f"{flag}={out / 'previous.log'}")
    return flags


def run(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="autorca-k8s")
    parser.add_argument("pod", type=_name)
    parser.add_argument("-n", "--namespace", default="default", type=_name)
    parser.add_argument("--context", default=None)
    parser.add_argument("--repo", default=None, help="Application repository: enables the code diff.")
    parser.add_argument("--environment", default="production", choices=["local", "staging", "production"])
    parser.add_argument("--format", default="text", choices=["text", "json"])
    parser.add_argument("--out", default=None, help="Keep the evidence files in this directory.")
    args = parser.parse_args(argv)

    out = Path(args.out or tempfile.mkdtemp(prefix="autorca-")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    try:
        flags = collect(args.pod, args.namespace, args.context, out)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"[error] collection failed: {redact_text(str(error))}", file=sys.stderr)
        return 1
    repo = Path(args.repo).resolve() if args.repo else ROOT
    command = ["analyze", f"--repo={repo}", f"--allow-root={repo}", f"--allow-root={out}",
               f"--environment={args.environment}", f"--format={args.format}", *flags]
    if not args.repo:
        command.append("--no-diff")
    print(f"[info] evidence saved in {out}", file=sys.stderr)
    return autorca(command)


if __name__ == "__main__":
    sys.exit(run())
