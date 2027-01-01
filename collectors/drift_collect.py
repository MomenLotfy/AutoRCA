"""Pre-deploy drift check: declared config vs actual runtime state.

    autorca drift --declared k8s.yaml --actual cluster.yaml
    autorca drift --declared compose.yaml --actual docker-inspect.json
    autorca drift --declared k8s.yaml --live -n production [--context C]
                  [--format text|json] [--fail-on-drift]

Read-only. Declared/actual files are read through AccessPolicy (the
allowed roots default to the directories holding the given files).
Live mode uses the user's kubectl with `get` only: workloads and
services as JSON, Secret/ConfigMap existence via `-o name` so no
secret value ever reaches this process. Env values inside a fetched
workload spec are dropped by the drift engine at parse time and are
never printed or stored.

Exit codes: 0 = no drift (or drift reported without --fail-on-drift),
1 = drift at medium/high severity with --fail-on-drift, or an
operational failure (the printed status distinguishes the two),
2 = abstained (insufficient evidence), 64 = usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from access import AccessDenied, AccessPolicy, ResourceTooLarge
from drift.engine import (
    DriftInputError,
    build_report,
    parse_env_names,
    parse_snapshot,
    render_text,
    snapshot_from_documents,
)
from redaction import redact_text

DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES_CEILING = 64 * 1024 * 1024
EXIT_USAGE = 64
_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")
_CONTEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@:-]{0,253}")
_KUBECTL_KINDS = {
    "Deployment": "deployment",
    "StatefulSet": "statefulset",
    "DaemonSet": "daemonset",
    "ReplicaSet": "replicaset",
    "Job": "job",
    "CronJob": "cronjob",
    "Pod": "pod",
    "Service": "service",
}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {redact_text(message)}\n")


def _name(value):
    if not _NAME.fullmatch(value):
        raise argparse.ArgumentTypeError("not a valid Kubernetes name")
    return value


def build_arg_parser():
    parser = _Parser(prog="autorca drift")
    parser.add_argument("--declared", action="append", required=True,
                        metavar="FILE",
                        help="Declared config: k8s manifests or compose YAML. Repeatable.")
    parser.add_argument("--actual", action="append", default=None,
                        metavar="FILE",
                        help="Actual state snapshot: kubectl get -o yaml/json, "
                             "compose YAML, or docker inspect JSON. Repeatable.")
    parser.add_argument("--live", action="store_true",
                        help="Read actual state from the cluster with kubectl get (read-only).")
    parser.add_argument("-n", "--namespace", default="default", type=_name,
                        help="Namespace for --live (default: default).")
    parser.add_argument("--context", default=None,
                        help="kubectl context for --live.")
    parser.add_argument("--env-names", default=None, metavar="FILE",
                        help="File of required env names, one per line "
                             "(values after '=' are discarded, never read).")
    parser.add_argument("--actual-includes-objects", action="store_true",
                        help="Assert the --actual snapshot includes the full "
                             "Secret/ConfigMap inventory, so a referenced "
                             "object absent from it is proven missing.")
    parser.add_argument("--allow-root", action="append", default=None,
                        metavar="PATH", dest="allow_roots",
                        help="Directory the tool may read from. Repeatable. "
                             "Defaults to the directories holding the given files.")
    parser.add_argument("--max-file-bytes", type=int, default=None, metavar="N",
                        help="Largest file read, in bytes (default 8 MiB; "
                             "hard ceiling 64 MiB).")
    parser.add_argument("--format", choices=["text", "json"], default="text",
                        help="Report format.")
    parser.add_argument("--fail-on-drift", action="store_true",
                        help="CI gate: exit 1 when drift at medium or high "
                             "severity is found (low findings only report).")
    return parser


def _read_files(args, paths):
    max_bytes = args.max_file_bytes or DEFAULT_MAX_FILE_BYTES
    if max_bytes < 1 or max_bytes > MAX_FILE_BYTES_CEILING:
        raise DriftInputError(
            f"--max-file-bytes must be between 1 and {MAX_FILE_BYTES_CEILING}")
    absolute = [str(Path(p).absolute()) for p in paths]
    roots = args.allow_roots or sorted({str(Path(p).parent) for p in absolute})
    try:
        policy = AccessPolicy.from_roots(roots, max_bytes=max_bytes)
    except ValueError:
        raise DriftInputError(
            "every allowed root must be an existing directory") from None
    texts = []
    with policy:
        for path in absolute:
            authorized = policy.open_text(path)
            try:
                texts.append(authorized.content)
            finally:
                os.close(authorized.fd)
    return texts


def _kubectl(context, *args):
    command = ["kubectl"] + ([f"--context={context}"] if context else []) + list(args)
    return subprocess.run(command, capture_output=True, text=True,
                          errors="replace", timeout=30)


def _is_not_found(done):
    text = (done.stderr or "").lower()
    return "notfound" in text.replace(" ", "") or "not found" in text


def collect_live(declared, namespace, context):
    """Fetch actual state for exactly the declared objects, read-only.

    Secret/ConfigMap objects are probed with `-o name` only: existence
    is proven without any value reaching this process.
    """
    if context is not None and not _CONTEXT.fullmatch(context):
        raise DriftInputError("--context is not a valid kubectl context name")
    documents = []
    objects = {}

    def fetch(kind, name, ns):
        resource = _KUBECTL_KINDS[kind]
        if not _NAME.fullmatch(name):
            raise DriftInputError(
                "declared object name is not a valid Kubernetes name; "
                "refusing to query the cluster with it")
        done = _kubectl(context, "get", resource, name,
                        f"--namespace={ns}", "-o", "json")
        if done.returncode == 0:
            try:
                documents.append(json.loads(done.stdout))
            except ValueError:
                raise DriftInputError(
                    "kubectl returned output that is not valid JSON") from None
        elif not _is_not_found(done):
            detail = redact_text((done.stderr or "").strip())[:300]
            raise DriftInputError(
                f"kubectl get {resource} failed"
                + (f": {detail}" if detail else ""))

    for workload in declared.workloads.values():
        if workload.kind not in _KUBECTL_KINDS:
            raise DriftInputError(
                "--live supports Kubernetes workloads only; "
                "use --actual with a snapshot for compose/docker state")
        fetch(workload.kind, workload.name, workload.namespace or namespace)
    for service in declared.services.values():
        fetch("Service", service.name, service.namespace or namespace)

    refs = set()
    for workload in declared.workloads.values():
        for container in workload.containers.values():
            for kind, name, _key, _optional in container.refs:
                refs.add((kind, workload.namespace or namespace, name))
    for kind, ns, name in sorted(refs):
        if not _NAME.fullmatch(name):
            raise DriftInputError(
                "declared Secret/ConfigMap reference name is not a valid "
                "Kubernetes name; refusing to query the cluster with it")
        done = _kubectl(context, "get", kind.lower(), name,
                        f"--namespace={ns}", "-o", "name")
        if done.returncode == 0:
            objects[(kind, ns, name)] = None  # existence known, keys not fetched
        elif not _is_not_found(done):
            detail = redact_text((done.stderr or "").strip())[:300]
            raise DriftInputError(
                f"kubectl get {kind.lower()} failed"
                + (f": {detail}" if detail else ""))

    snapshot = snapshot_from_documents(documents,
                                       object_inventory_complete=True)
    snapshot.objects.update(objects)
    return snapshot


def run(argv=None, kubectl=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if bool(args.actual) == bool(args.live):
        print("[error] give exactly one of --actual FILE or --live",
              file=sys.stderr)
        return EXIT_USAGE
    if args.actual_includes_objects and args.live:
        print("[error] --actual-includes-objects applies to --actual only",
              file=sys.stderr)
        return EXIT_USAGE
    try:
        declared = parse_snapshot(_read_files(args, args.declared))
        required_env = set()
        if args.env_names:
            required_env = parse_env_names(_read_files(args, [args.env_names])[0])
        if args.live:
            if kubectl is not None:  # test seam; production uses _kubectl
                original = globals()["_kubectl"]
                globals()["_kubectl"] = kubectl
                try:
                    actual = collect_live(declared, args.namespace, args.context)
                finally:
                    globals()["_kubectl"] = original
            else:
                actual = collect_live(declared, args.namespace, args.context)
        else:
            actual = parse_snapshot(
                _read_files(args, args.actual),
                object_inventory_complete=args.actual_includes_objects)
        document = build_report(declared, actual,
                                required_env_names=required_env)
    except FileNotFoundError:
        print("[error] kubectl is not installed; install kubectl or use "
              "--actual with a saved snapshot", file=sys.stderr)
        return 1
    except (DriftInputError, AccessDenied, ResourceTooLarge,
            subprocess.TimeoutExpired) as error:
        print(f"[error] {redact_text(str(error))}", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(document, ensure_ascii=False, indent=2))
    else:
        print(render_text(document))
    if document["status"] == "abstained":
        return 2
    if document["status"] == "drift" and args.fail_on_drift:
        severities = document["summary"]["by_severity"]
        if severities["high"] or severities["medium"]:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(run())
