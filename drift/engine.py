"""Deterministic declared-vs-actual drift comparison.

Contract (same principles as the diagnosis engine):
  * Evidence decides. A finding exists only when a whitelisted field
    was read from both sides and the two values differ, or an object
    was proven absent from a complete inventory.
  * Insufficient evidence abstains. Empty declared/actual input, or a
    check that could not be verified (for example a Secret reference
    when the actual snapshot carries no Secret/ConfigMap inventory),
    is reported as unverified -- never silently treated as matching.
  * No secret values, ever. Only whitelisted fields enter the model:
    names, images, ports, replica counts, resource quantities, env
    *names*, and Secret/ConfigMap *names and keys*. Env values,
    Secret/ConfigMap data values, annotations, command/args and labels
    (except the compose service label used for identity) are dropped
    at parse time and cannot reach a report.
  * Confidence is an evidence weight (a rule weight such as 0.95),
    never a percentage and never a measured probability.

This module is pure: no filesystem, no subprocess, no network.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

SCHEMA_VERSION = 1

_WORKLOAD_KINDS = {
    "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "Pod",
}
# CronJob wraps a Job template; handled separately.
_OBJECT_KINDS = {"Secret", "ConfigMap"}
_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
# Evidence weights are rule weights, not probabilities.
_WEIGHTS = {
    "missing_env": 0.95,
    "missing_secret_ref": 0.95,
    "missing_configmap_ref": 0.95,
    "missing_secret_key": 0.95,
    "missing_configmap_key": 0.95,
    "image_drift": 0.95,
    "missing_port": 0.9,
    "missing_service": 0.9,
    "missing_service_port": 0.9,
    "missing_container": 0.9,
    "missing_resource_limit": 0.9,
    "replica_drift": 0.9,
    "replicas_not_ready": 0.85,
    "missing_workload": 0.85,
    "resource_drift": 0.85,
    "extra_env": 0.7,
    "extra_port": 0.7,
    "extra_service_port": 0.7,
    "extra_container": 0.7,
    "extra_workload": 0.7,
    "extra_service": 0.7,
}
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class DriftInputError(RuntimeError):
    """Malformed input. Messages never echo input content."""


def _clean(value, limit=200):
    text = _CONTROL.sub("", str(value)).strip()
    return text[:limit]


@dataclass
class Container:
    name: str
    image: str | None = None
    ports: set = field(default_factory=set)          # {(port, protocol)}
    env_names: set = field(default_factory=set)
    refs: set = field(default_factory=set)           # {(kind, name, key|None, optional)}
    resources: dict = field(default_factory=dict)    # {"limits.cpu": 0.5, ...}
    init: bool = False


@dataclass
class Workload:
    kind: str
    namespace: str
    name: str
    replicas: int | None = None
    ready_replicas: int | None = None
    containers: dict = field(default_factory=dict)   # name -> Container

    @property
    def label(self):
        return f"{self.kind}/{self.namespace + '/' if self.namespace else ''}{self.name}"


@dataclass
class Service:
    namespace: str
    name: str
    ports: set = field(default_factory=set)          # {(port, target, protocol, node_port|None)}
    selector: dict = field(default_factory=dict)

    @property
    def label(self):
        return f"Service/{self.namespace + '/' if self.namespace else ''}{self.name}"


@dataclass
class Snapshot:
    workloads: dict = field(default_factory=dict)    # (kind, ns, name) -> Workload
    services: dict = field(default_factory=dict)     # (ns, name) -> Service
    # (kind, ns, name) -> set of keys, or None when only existence is known.
    objects: dict = field(default_factory=dict)
    object_inventory_complete: bool = False
    duplicates: list = field(default_factory=list)
    ignored_kinds: list = field(default_factory=list)
    notes: list = field(default_factory=list)


# --------------------------------------------------------------------------
# Parsing helpers. Every structural surprise is a DriftInputError with a
# content-free message; nothing from the input is interpolated into errors.
# --------------------------------------------------------------------------

def _mapping(value, what):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise DriftInputError(f"malformed input: {what} must be a mapping")
    return value


def _sequence(value, what):
    if value is None:
        return []
    if not isinstance(value, list):
        raise DriftInputError(f"malformed input: {what} must be a list")
    return value


def _port_number(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise DriftInputError(f"malformed input: {what} must be a port number")
    return value


def normalize_image(image):
    """Canonical image reference; userinfo (credentials) is stripped."""
    if image is None:
        return None
    text = _clean(image, 512)
    if not text:
        return None
    if "://" in text:  # not a normal image ref; drop any credentials
        text = text.split("://", 1)[1]
    if "@" in text and "/" in text.split("@", 1)[0] and ":" in text.split("@", 1)[0]:
        # user:password@registry/... form -- keep only the registry part.
        head, _, tail = text.partition("@")
        if "sha256" not in tail and "." not in head:
            text = tail
    digest = None
    if "@sha256:" in text:
        text, _, digest = text.partition("@")
        digest = "sha256:" + digest.split(":", 1)[1] if ":" in digest else digest
    last = text.rsplit("/", 1)[-1]
    if ":" in last:
        repo, _, tag = text.rpartition(":")
    else:
        repo, tag = text, "latest"
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if repo.startswith(prefix):
            repo = repo[len(prefix):]
            break
    if repo.startswith("library/"):
        repo = repo[len("library/"):]
    return {"repo": repo, "tag": tag, "digest": digest,
            "display": f"{repo}:{tag}" + (f"@{digest}" if digest else "")}


def _cpu(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    try:
        if text.endswith("m"):
            return float(text[:-1]) / 1000.0
        if text.endswith("n"):
            return float(text[:-1]) / 1e9
        if text.endswith("u"):
            return float(text[:-1]) / 1e6
        return float(text)
    except ValueError:
        raise DriftInputError("malformed input: cpu quantity is not parseable") from None


_MEMORY_UNITS = {
    "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4,
    "K": 1000, "M": 1000 ** 2, "G": 1000 ** 3, "T": 1000 ** 4,
    "k": 1000, "m": 0.001,
}


def _memory(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    for suffix in sorted(_MEMORY_UNITS, key=len, reverse=True):
        if text.endswith(suffix):
            try:
                return float(text[:-len(suffix)]) * _MEMORY_UNITS[suffix]
            except ValueError:
                break
    try:
        return float(text)
    except ValueError:
        raise DriftInputError("malformed input: memory quantity is not parseable") from None


def _resources(raw, what):
    out = {}
    raw = _mapping(raw, what)
    for section in ("limits", "requests"):
        values = _mapping(raw.get(section), f"{what}.{section}")
        if values.get("cpu") is not None:
            out[f"{section}.cpu"] = _cpu(values["cpu"])
        if values.get("memory") is not None:
            out[f"{section}.memory"] = _memory(values["memory"])
    return out


def _k8s_container(raw, init=False):
    raw = _mapping(raw, "container")
    name = _clean(raw.get("name") or "")
    if not name:
        raise DriftInputError("malformed input: container without a name")
    container = Container(name=name, image=normalize_image(raw.get("image")), init=init)
    for entry in _sequence(raw.get("ports"), "container ports"):
        entry = _mapping(entry, "container port")
        if entry.get("containerPort") is not None:
            container.ports.add((
                _port_number(entry["containerPort"], "containerPort"),
                _clean(entry.get("protocol") or "TCP").upper()))
    for entry in _sequence(raw.get("env"), "container env"):
        entry = _mapping(entry, "env entry")
        env_name = _clean(entry.get("name") or "")
        if env_name:
            container.env_names.add(env_name)
        # entry["value"] is deliberately never read into the model.
        value_from = _mapping(entry.get("valueFrom"), "env valueFrom")
        for field_name, kind in (("secretKeyRef", "Secret"),
                                 ("configMapKeyRef", "ConfigMap")):
            ref = _mapping(value_from.get(field_name), field_name)
            if ref.get("name"):
                container.refs.add((kind, _clean(ref["name"]),
                                    _clean(ref["key"]) if ref.get("key") else None,
                                    bool(ref.get("optional"))))
    for entry in _sequence(raw.get("envFrom"), "container envFrom"):
        entry = _mapping(entry, "envFrom entry")
        for field_name, kind in (("secretRef", "Secret"),
                                 ("configMapRef", "ConfigMap")):
            ref = _mapping(entry.get(field_name), field_name)
            if ref.get("name"):
                container.refs.add((kind, _clean(ref["name"]), None,
                                    bool(ref.get("optional"))))
    container.resources = _resources(raw.get("resources"), "container resources")
    return container


def _pod_spec_refs(pod_spec):
    refs = set()
    for volume in _sequence(pod_spec.get("volumes"), "volumes"):
        volume = _mapping(volume, "volume")
        for field_name, kind in (("secret", "Secret"), ("configMap", "ConfigMap")):
            source = _mapping(volume.get(field_name), f"volume {field_name}")
            name = source.get("secretName") or source.get("name")
            if name:
                refs.add((kind, _clean(name), None, bool(source.get("optional"))))
    return refs


def _k8s_workload(doc):
    kind = doc["kind"]
    metadata = _mapping(doc.get("metadata"), "metadata")
    name = _clean(metadata.get("name") or "")
    if not name:
        raise DriftInputError("malformed input: workload without metadata.name")
    namespace = _clean(metadata.get("namespace") or "")
    spec = _mapping(doc.get("spec"), "spec")
    if kind == "Pod":
        pod_spec = spec
        replicas = None
    elif kind == "CronJob":
        job_spec = _mapping(_mapping(spec.get("jobTemplate"), "jobTemplate").get("spec"),
                            "jobTemplate.spec")
        pod_spec = _mapping(_mapping(job_spec.get("template"), "template").get("spec"),
                            "template.spec")
        replicas = None
    else:
        pod_spec = _mapping(_mapping(spec.get("template"), "template").get("spec"),
                            "template.spec")
        replicas = spec.get("replicas", 1 if kind != "DaemonSet" else None)
        if replicas is not None and (isinstance(replicas, bool)
                                     or not isinstance(replicas, int) or replicas < 0):
            raise DriftInputError("malformed input: replicas must be a non-negative integer")
    workload = Workload(kind=kind, namespace=namespace, name=name, replicas=replicas)
    status = _mapping(doc.get("status"), "status")
    ready = status.get("readyReplicas")
    if isinstance(ready, int) and not isinstance(ready, bool):
        workload.ready_replicas = ready
    volume_refs = _pod_spec_refs(pod_spec)
    for group, init in (("containers", False), ("initContainers", True)):
        for raw in _sequence(pod_spec.get(group), group):
            container = _k8s_container(raw, init=init)
            container.refs |= volume_refs
            if container.name in workload.containers:
                raise DriftInputError("malformed input: duplicate container name in one workload")
            workload.containers[container.name] = container
    if not workload.containers:
        raise DriftInputError("malformed input: workload declares no containers")
    return workload


def _k8s_service(doc):
    metadata = _mapping(doc.get("metadata"), "metadata")
    name = _clean(metadata.get("name") or "")
    if not name:
        raise DriftInputError("malformed input: service without metadata.name")
    spec = _mapping(doc.get("spec"), "service spec")
    service = Service(namespace=_clean(metadata.get("namespace") or ""), name=name)
    for entry in _sequence(spec.get("ports"), "service ports"):
        entry = _mapping(entry, "service port")
        if entry.get("port") is None:
            continue
        target = entry.get("targetPort", entry["port"])
        target = target if isinstance(target, int) and not isinstance(target, bool) \
            else _clean(target)
        node_port = entry.get("nodePort")
        service.ports.add((
            _port_number(entry["port"], "service port"), target,
            _clean(entry.get("protocol") or "TCP").upper(),
            node_port if isinstance(node_port, int) and not isinstance(node_port, bool)
            else None))
    selector = _mapping(spec.get("selector"), "service selector")
    service.selector = {_clean(k): _clean(v) for k, v in selector.items()}
    return service


def _compose_port(entry):
    """Return (container_port, protocol) from a compose port entry."""
    if isinstance(entry, int) and not isinstance(entry, bool):
        return (_port_number(entry, "compose port"), "TCP")
    if isinstance(entry, dict):
        target = entry.get("target")
        if target is None:
            raise DriftInputError("malformed input: compose port without target")
        return (_port_number(int(target), "compose port"),
                _clean(entry.get("protocol") or "tcp").upper())
    text = _clean(entry)
    protocol = "TCP"
    if "/" in text:
        text, _, proto = text.rpartition("/")
        protocol = proto.upper()
    parts = text.split(":")
    try:
        container_port = int(parts[-1].split("-")[0])
    except ValueError:
        raise DriftInputError("malformed input: compose port is not parseable") from None
    return (_port_number(container_port, "compose port"), protocol)


def _compose_workload(name, raw, snapshot):
    raw = _mapping(raw, "compose service")
    workload = Workload(kind="ComposeService", namespace="", name=_clean(name))
    container = Container(name=_clean(name),
                          image=normalize_image(raw.get("image")))
    for entry in _sequence(raw.get("ports"), "compose ports"):
        container.ports.add(_compose_port(entry))
    for entry in _sequence(raw.get("expose"), "compose expose"):
        container.ports.add(_compose_port(entry))
    environment = raw.get("environment")
    if isinstance(environment, dict):
        # Keys only; values are never read into the model.
        container.env_names |= {_clean(k) for k in environment if _clean(k)}
    elif isinstance(environment, list):
        for entry in environment:
            env_name = _clean(str(entry).split("=", 1)[0])
            if env_name:
                container.env_names.add(env_name)
    elif environment is not None:
        raise DriftInputError("malformed input: compose environment must be a list or mapping")
    if raw.get("env_file"):
        snapshot.notes.append(
            f"{workload.label}: env_file contents are not read; "
            "env names from that file are unverified")
    deploy = _mapping(raw.get("deploy"), "compose deploy")
    replicas = deploy.get("replicas", raw.get("scale"))
    if replicas is not None:
        if isinstance(replicas, bool) or not isinstance(replicas, int) or replicas < 0:
            raise DriftInputError("malformed input: compose replicas must be a non-negative integer")
        workload.replicas = replicas
    resources = _mapping(deploy.get("resources"), "compose resources")
    for section, target in (("limits", "limits"), ("reservations", "requests")):
        values = _mapping(resources.get(section), f"compose resources.{section}")
        if values.get("cpus") is not None:
            container.resources[f"{target}.cpu"] = _cpu(values["cpus"])
        if values.get("memory") is not None:
            container.resources[f"{target}.memory"] = _memory(values["memory"])
    if raw.get("cpus") is not None:
        container.resources.setdefault("limits.cpu", _cpu(raw["cpus"]))
    if raw.get("mem_limit") is not None:
        container.resources.setdefault("limits.memory", _memory(raw["mem_limit"]))
    for entry in _sequence(raw.get("secrets"), "compose secrets"):
        ref_name = entry.get("source") if isinstance(entry, dict) else entry
        if ref_name:
            container.refs.add(("Secret", _clean(ref_name), None, False))
    for entry in _sequence(raw.get("configs"), "compose configs"):
        ref_name = entry.get("source") if isinstance(entry, dict) else entry
        if ref_name:
            container.refs.add(("ConfigMap", _clean(ref_name), None, False))
    workload.containers[container.name] = container
    return workload


def _docker_workload(doc):
    config = _mapping(doc.get("Config"), "docker Config")
    labels = _mapping(config.get("Labels"), "docker Labels")
    name = _clean(labels.get("com.docker.compose.service")
                  or str(doc.get("Name") or "").lstrip("/"))
    if not name:
        raise DriftInputError("malformed input: docker container without a name")
    workload = Workload(kind="ComposeService", namespace="", name=name)
    container = Container(name=name, image=normalize_image(config.get("Image")))
    for entry in _sequence(config.get("Env"), "docker Env"):
        env_name = _clean(str(entry).split("=", 1)[0])
        if env_name:
            container.env_names.add(env_name)
    host = _mapping(doc.get("HostConfig"), "docker HostConfig")
    bindings = _mapping(host.get("PortBindings"), "docker PortBindings")
    exposed = _mapping(config.get("ExposedPorts"), "docker ExposedPorts")
    for key in list(bindings) + list(exposed):
        text = _clean(key)
        protocol = "TCP"
        if "/" in text:
            text, _, proto = text.rpartition("/")
            protocol = proto.upper()
        try:
            container.ports.add((_port_number(int(text), "docker port"), protocol))
        except ValueError:
            raise DriftInputError("malformed input: docker port is not parseable") from None
    if host.get("Memory"):
        container.resources["limits.memory"] = float(host["Memory"])
    if host.get("NanoCpus"):
        container.resources["limits.cpu"] = float(host["NanoCpus"]) / 1e9
    workload.containers[name] = container
    return workload


def snapshot_from_documents(documents, object_inventory_complete=False):
    snapshot = Snapshot(object_inventory_complete=object_inventory_complete)
    for doc in documents:
        if doc is None:
            continue
        if isinstance(doc, list):  # docker inspect output
            for entry in doc:
                if not isinstance(entry, dict):
                    raise DriftInputError("malformed input: docker inspect entries must be mappings")
                _add_workload(snapshot, _docker_workload(entry))
            continue
        if not isinstance(doc, dict):
            raise DriftInputError("malformed input: each document must be a mapping")
        kind = _clean(doc.get("kind") or "")
        if kind == "List":
            inner = snapshot_from_documents(
                _sequence(doc.get("items"), "List items"),
                object_inventory_complete=object_inventory_complete)
            _merge(snapshot, inner)
        elif kind in _WORKLOAD_KINDS or kind == "CronJob":
            _add_workload(snapshot, _k8s_workload(doc))
        elif kind == "Service":
            service = _k8s_service(doc)
            key = (service.namespace, service.name)
            if key in snapshot.services:
                snapshot.duplicates.append(service.label)
            snapshot.services[key] = service
        elif kind in _OBJECT_KINDS:
            metadata = _mapping(doc.get("metadata"), "metadata")
            name = _clean(metadata.get("name") or "")
            if not name:
                raise DriftInputError("malformed input: object without metadata.name")
            keys = set()
            for section in ("data", "stringData", "binaryData"):
                # Keys only. Values are never copied into the model.
                keys |= {_clean(k) for k in _mapping(doc.get(section), section)}
            snapshot.objects[(kind, _clean(metadata.get("namespace") or ""), name)] = keys
        elif isinstance(doc.get("services"), dict):
            for svc_name, svc_raw in doc["services"].items():
                _add_workload(snapshot, _compose_workload(svc_name, svc_raw, snapshot))
            for section, kind_name in (("secrets", "Secret"), ("configs", "ConfigMap")):
                for obj_name in _mapping(doc.get(section), f"compose {section}"):
                    snapshot.objects.setdefault((kind_name, "", _clean(obj_name)), set())
        elif doc.get("Config") is not None and doc.get("Name") is not None:
            _add_workload(snapshot, _docker_workload(doc))
        elif kind:
            snapshot.ignored_kinds.append(kind)
        else:
            raise DriftInputError(
                "malformed input: document has no kind and is not a compose file")
    return snapshot


def _add_workload(snapshot, workload):
    key = (workload.kind, workload.namespace, workload.name)
    if key in snapshot.workloads:
        snapshot.duplicates.append(workload.label)
    snapshot.workloads[key] = workload


def _merge(target, inner):
    for workload in inner.workloads.values():
        _add_workload(target, workload)
    for key, service in inner.services.items():
        if key in target.services:
            target.duplicates.append(service.label)
        target.services[key] = service
    target.objects.update(inner.objects)
    target.duplicates += inner.duplicates
    target.ignored_kinds += inner.ignored_kinds
    target.notes += inner.notes


def parse_snapshot(texts, object_inventory_complete=False):
    """Parse declared/actual texts (YAML or JSON) into a Snapshot."""
    documents = []
    for text in texts:
        if text is None or not str(text).strip():
            continue
        try:
            documents.extend(yaml.safe_load_all(text))
        except yaml.YAMLError:
            # Parser messages can quote the offending line, which may
            # hold a secret value. Never propagate them.
            raise DriftInputError(
                "malformed input: a document is not valid YAML/JSON") from None
    return snapshot_from_documents(
        documents, object_inventory_complete=object_inventory_complete)


def parse_env_names(text):
    """Env *names* from a names file. Values after '=' are discarded."""
    names = set()
    for line in str(text).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].strip()
        name = stripped.split("=", 1)[0].strip()
        if not _ENV_NAME.fullmatch(name):
            raise DriftInputError(
                "malformed input: env-names file holds a line that is not a name")
        names.add(name)
    return names


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------

def _match(declared_map, actual_map, key_of):
    """Pair declared with actual; an empty namespace matches any one
    unique counterpart. Returns (pairs, missing, extra)."""
    pairs, missing, used = [], [], set()
    for key in sorted(declared_map):
        declared = declared_map[key]
        if key in actual_map and key not in used:
            pairs.append((declared, actual_map[key]))
            used.add(key)
            continue
        candidates = [k for k in sorted(actual_map)
                      if k not in used and key_of(k) == key_of(key)
                      and (not k[-2] or not key[-2])]
        if len(candidates) == 1:
            pairs.append((declared, actual_map[candidates[0]]))
            used.add(candidates[0])
        else:
            missing.append(declared)
    extra = [actual_map[k] for k in sorted(actual_map) if k not in used]
    return pairs, missing, extra


class _Report:
    def __init__(self):
        self.findings = []
        self.unverified = []

    def add(self, type_, severity, workload, evidence, next_step,
            container=None, field_name=None, declared=None, actual=None):
        self.findings.append({
            "type": type_, "severity": severity, "workload": workload,
            "container": container, "field": field_name,
            "declared": declared, "actual": actual,
            "evidence": evidence, "evidence_weight": _WEIGHTS[type_],
            "next_step": next_step,
        })

    def unverified_add(self, check, workload, reference, reason):
        entry = {"check": check, "workload": workload,
                 "reference": reference, "reason": reason}
        if entry not in self.unverified:
            self.unverified.append(entry)


def _fmt_ports(ports):
    return sorted(f"{port}/{proto}" for port, proto in ports)


def _fmt_quantity(field_name, value):
    if field_name.endswith(".cpu"):
        return f"{value:g} cpu"
    return f"{value / (1024 ** 2):g} MiB"


def _compare_container(report, workload_label, declared, actual):
    if declared.image and actual.image:
        d, a = declared.image, actual.image
        if d["repo"] != a["repo"] or d["tag"] != a["tag"]:
            report.add(
                "image_drift", "high", workload_label,
                f"declared image {d['display']} but actual runs {a['display']}",
                "Deploy the declared image or update the declared tag if the "
                "running image is the intended one.",
                container=declared.name, field_name="image",
                declared=d["display"], actual=a["display"])
        elif d["digest"] and a["digest"] and d["digest"] != a["digest"]:
            report.add(
                "image_drift", "medium", workload_label,
                f"same image tag {d['repo']}:{d['tag']} but declared digest "
                f"{d['digest']} differs from actual {a['digest']}",
                "Pin the digest that should run, or drop the digest pin.",
                container=declared.name, field_name="image",
                declared=d["display"], actual=a["display"])
    elif declared.image and not actual.image:
        report.unverified_add("image", workload_label, declared.name,
                              "actual snapshot carries no image for this container")
    for port in sorted(declared.ports - actual.ports):
        report.add(
            "missing_port", "high", workload_label,
            f"declared container port {port[0]}/{port[1]} is not present "
            "on the actual container",
            "Check the deployed manifest/compose ports against the declared ones.",
            container=declared.name, field_name="ports",
            declared=_fmt_ports(declared.ports), actual=_fmt_ports(actual.ports))
    for port in sorted(actual.ports - declared.ports):
        report.add(
            "extra_port", "low", workload_label,
            f"actual container exposes {port[0]}/{port[1]} which is not declared",
            "Declare the port or remove it from the running configuration.",
            container=declared.name, field_name="ports",
            declared=_fmt_ports(declared.ports), actual=_fmt_ports(actual.ports))
    for env_name in sorted(declared.env_names - actual.env_names):
        report.add(
            "missing_env", "high", workload_label,
            f"declared env name {env_name} is not set on the actual container "
            "(names compared only; no values were read)",
            f"Set {env_name} in the target environment before deploying.",
            container=declared.name, field_name="env", declared=env_name, actual=None)
    for env_name in sorted(actual.env_names - declared.env_names):
        report.add(
            "extra_env", "low", workload_label,
            f"actual container sets env name {env_name} which is not declared",
            "Declare it or remove it so the declared config stays the source of truth.",
            container=declared.name, field_name="env", declared=None, actual=env_name)
    for field_name in sorted(set(declared.resources) | set(actual.resources)):
        d_val = declared.resources.get(field_name)
        a_val = actual.resources.get(field_name)
        if d_val is None:
            continue  # actual-only resource setting: not claimed as drift
        if a_val is None:
            severity = "high" if field_name.startswith("limits.") else "medium"
            report.add(
                "missing_resource_limit" if field_name.startswith("limits.")
                else "resource_drift",
                severity, workload_label,
                f"declared {field_name}={_fmt_quantity(field_name, d_val)} "
                "but the actual container sets no value",
                "Apply the declared resource settings before deploying.",
                container=declared.name, field_name=field_name,
                declared=_fmt_quantity(field_name, d_val), actual=None)
        elif abs(d_val - a_val) > max(1e-9, abs(d_val) * 1e-6):
            report.add(
                "resource_drift",
                "medium" if field_name.startswith("limits.") else "low",
                workload_label,
                f"declared {field_name}={_fmt_quantity(field_name, d_val)} "
                f"but actual is {_fmt_quantity(field_name, a_val)}",
                "Reconcile the resource settings with the declared values.",
                container=declared.name, field_name=field_name,
                declared=_fmt_quantity(field_name, d_val),
                actual=_fmt_quantity(field_name, a_val))


def _check_refs(report, declared_snapshot, actual_snapshot, pairs):
    """Secret/ConfigMap references from declared containers."""
    seen = set()
    for declared, _actual in pairs:
        for container in declared.containers.values():
            for kind, name, key, optional in sorted(
                    container.refs, key=lambda r: (r[0], r[1], r[2] or "")):
                marker = (declared.label, kind, name, key)
                if marker in seen:
                    continue
                seen.add(marker)
                keys = _lookup_object(actual_snapshot, kind,
                                      declared.namespace, name)
                if keys is _ABSENT:
                    if actual_snapshot.object_inventory_complete:
                        report.add(
                            f"missing_{kind.lower()}_ref",
                            "low" if optional else "high", declared.label,
                            f"declared config references {kind} '{name}'"
                            + (f" key '{key}'" if key else "")
                            + " but no such object exists in the actual "
                              "inventory (names only; no values were read)",
                            f"Create {kind} '{name}' in the target namespace "
                            "before deploying, or fix the reference.",
                            container=container.name, field_name="env_ref",
                            declared=f"{kind}/{name}" + (f"#{key}" if key else ""),
                            actual=None)
                    else:
                        report.unverified_add(
                            f"{kind.lower()}_ref", declared.label,
                            f"{kind}/{name}",
                            "actual snapshot carries no complete Secret/ConfigMap "
                            "inventory; pass --actual-includes-objects or use "
                            "--live to verify existence")
                elif keys is None:
                    if key:
                        report.unverified_add(
                            f"{kind.lower()}_key", declared.label,
                            f"{kind}/{name}#{key}",
                            "object existence was verified but its keys were "
                            "not fetched (values are never read)")
                elif key and key not in keys:
                    report.add(
                        f"missing_{kind.lower()}_key",
                        "low" if optional else "high", declared.label,
                        f"{kind} '{name}' exists in the actual inventory but "
                        f"has no key '{key}' (key names only; no values "
                        "were read)",
                        f"Add key '{key}' to {kind} '{name}' before deploying.",
                        container=container.name, field_name="env_ref",
                        declared=f"{kind}/{name}#{key}", actual=f"{kind}/{name}")


class _Absent:
    pass


_ABSENT = _Absent()


def _lookup_object(snapshot, kind, namespace, name):
    exact = (kind, namespace, name)
    if exact in snapshot.objects:
        return snapshot.objects[exact]
    candidates = [v for (k, ns, n), v in snapshot.objects.items()
                  if k == kind and n == name and (not ns or not namespace)]
    if len(candidates) == 1:
        return candidates[0]
    return _ABSENT


def build_report(declared, actual, required_env_names=()):
    """Compare two Snapshots. Returns the report dict (JSON-ready)."""
    report = _Report()
    for note in declared.notes + actual.notes:
        report.unverified_add("env_file", "-", "-", note)

    if declared.duplicates or actual.duplicates:
        dupes = sorted(set(declared.duplicates + actual.duplicates))
        return _finish(report, "abstained",
                       "duplicate workload/service identity makes the "
                       f"comparison ambiguous: {', '.join(dupes)}",
                       declared, actual)
    if not declared.workloads and not declared.services:
        return _finish(report, "abstained",
                       "declared input contains no workload or service to compare",
                       declared, actual)
    if not actual.workloads and not actual.services and not actual.objects:
        return _finish(report, "abstained",
                       "actual input is empty; there is no runtime state to "
                       "compare against, so drift can neither be proven nor ruled out",
                       declared, actual)

    pairs, missing, extra = _match(
        declared.workloads, actual.workloads, lambda k: (k[0], k[2]))
    for workload in missing:
        report.add(
            "missing_workload", "medium", workload.label,
            f"declared {workload.label} is not present in the actual state "
            "(new workload, or it was deleted)",
            "Confirm this is an intended first deploy; otherwise check "
            "namespace and name before deploying.",
            declared=workload.label, actual=None)
    for workload in extra:
        report.add(
            "extra_workload", "low", workload.label,
            f"actual {workload.label} is not in the declared config",
            "Declare it or confirm it is managed elsewhere.",
            declared=None, actual=workload.label)
    for declared_w, actual_w in pairs:
        if (declared_w.replicas is not None and actual_w.replicas is not None
                and declared_w.replicas != actual_w.replicas):
            report.add(
                "replica_drift", "medium", declared_w.label,
                f"declared replicas={declared_w.replicas} but actual "
                f"spec.replicas={actual_w.replicas}",
                "Scale to the declared count or update the declared replicas.",
                field_name="replicas",
                declared=declared_w.replicas, actual=actual_w.replicas)
        if (declared_w.replicas is not None
                and actual_w.ready_replicas is not None
                and actual_w.ready_replicas < declared_w.replicas):
            report.add(
                "replicas_not_ready", "medium", declared_w.label,
                f"declared replicas={declared_w.replicas} but only "
                f"{actual_w.ready_replicas} replica(s) are ready in the actual state",
                "Investigate why replicas are not ready before deploying on top.",
                field_name="ready_replicas",
                declared=declared_w.replicas, actual=actual_w.ready_replicas)
        for name in sorted(set(declared_w.containers) - set(actual_w.containers)):
            report.add(
                "missing_container", "high", declared_w.label,
                f"declared container '{name}' is not present in the actual workload",
                "Check the deployed pod spec against the declared one.",
                container=name, declared=name, actual=None)
        for name in sorted(set(actual_w.containers) - set(declared_w.containers)):
            report.add(
                "extra_container", "low", declared_w.label,
                f"actual workload runs container '{name}' which is not declared",
                "Declare the container or remove it from the running spec.",
                container=name, declared=None, actual=name)
        for name in sorted(set(declared_w.containers) & set(actual_w.containers)):
            _compare_container(report, declared_w.label,
                               declared_w.containers[name],
                               actual_w.containers[name])

    svc_pairs, svc_missing, svc_extra = _match(
        declared.services, actual.services, lambda k: (k[1],))
    for service in svc_missing:
        report.add(
            "missing_service", "high", service.label,
            f"declared {service.label} is not present in the actual state",
            "Apply the Service or fix its name/namespace before deploying.",
            declared=service.label, actual=None)
    for service in svc_extra:
        report.add(
            "extra_service", "low", service.label,
            f"actual {service.label} is not in the declared config",
            "Declare it or confirm it is managed elsewhere.",
            declared=None, actual=service.label)
    for declared_s, actual_s in svc_pairs:
        for port in sorted(declared_s.ports - actual_s.ports, key=str):
            report.add(
                "missing_service_port", "high", declared_s.label,
                f"declared service port {port[0]}->{port[1]}/{port[2]}"
                + (f" nodePort={port[3]}" if port[3] else "")
                + " is not present on the actual service",
                "Reconcile the Service ports with the declared ones.",
                field_name="ports",
                declared=sorted(str(p) for p in declared_s.ports),
                actual=sorted(str(p) for p in actual_s.ports))
        for port in sorted(actual_s.ports - declared_s.ports, key=str):
            report.add(
                "extra_service_port", "low", declared_s.label,
                f"actual service exposes port {port[0]}->{port[1]}/{port[2]} "
                "which is not declared",
                "Declare the port or remove it from the running Service.",
                field_name="ports",
                declared=sorted(str(p) for p in declared_s.ports),
                actual=sorted(str(p) for p in actual_s.ports))

    _check_refs(report, declared, actual, pairs)

    if required_env_names:
        actual_env = set()
        for _d, actual_w in pairs:
            for container in actual_w.containers.values():
                actual_env |= container.env_names
        if not pairs:
            report.unverified_add(
                "env_names", "-", ", ".join(sorted(required_env_names)),
                "no declared workload matched an actual workload, so "
                "required env names could not be checked")
        else:
            for env_name in sorted(set(required_env_names) - actual_env):
                report.add(
                    "missing_env", "high", "(env-names)",
                    f"required env name {env_name} is not set on any matched "
                    "actual container (names compared only; no values were read)",
                    f"Set {env_name} in the target environment before deploying.",
                    field_name="env", declared=env_name, actual=None)

    if report.findings:
        return _finish(report, "drift", None, declared, actual)
    if report.unverified:
        return _finish(report, "abstained",
                       "no drift was proven, but some checks could not be "
                       "verified from the evidence given",
                       declared, actual)
    return _finish(report, "no_drift", None, declared, actual)


def _finish(report, status, reason, declared, actual):
    findings = sorted(
        report.findings,
        key=lambda f: (_SEVERITY_RANK[f["severity"]], f["type"],
                       f["workload"], f["container"] or "", f["field"] or "",
                       f["evidence"]))
    for index, finding in enumerate(findings, 1):
        finding["id"] = f"DRIFT-{index:03d}"
    by_severity = {level: sum(1 for f in findings if f["severity"] == level)
                   for level in ("high", "medium", "low")}
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "reason": reason,
        "summary": {
            "findings": len(findings),
            "by_severity": by_severity,
            "unverified": len(report.unverified),
            "declared_workloads": len(declared.workloads),
            "actual_workloads": len(actual.workloads),
            "declared_services": len(declared.services),
            "actual_services": len(actual.services),
            "ignored_kinds": sorted(set(declared.ignored_kinds
                                        + actual.ignored_kinds)),
        },
        "findings": findings,
        "unverified": report.unverified,
        "notes": [
            "Env and Secret/ConfigMap values were never read; names and "
            "key names only.",
            "evidence_weight is a rule weight, not a probability.",
        ],
    }


def render_text(document):
    lines = [f"AutoRCA drift: {document['status']}"]
    if document.get("reason"):
        lines.append(f"Reason: {document['reason']}")
    summary = document["summary"]
    lines.append(
        f"Findings: {summary['findings']} "
        f"(high {summary['by_severity']['high']}, "
        f"medium {summary['by_severity']['medium']}, "
        f"low {summary['by_severity']['low']}); "
        f"unverified checks: {summary['unverified']}")
    for finding in document["findings"]:
        where = finding["workload"]
        if finding["container"]:
            where += f" container={finding['container']}"
        lines.append(
            f"[{finding['id']}] {finding['severity'].upper()} "
            f"{finding['type']} {where} "
            f"(evidence weight {finding['evidence_weight']:.2f})")
        lines.append(f"  evidence: {finding['evidence']}")
        lines.append(f"  next step: {finding['next_step']}")
    for entry in document["unverified"]:
        lines.append(
            f"UNVERIFIED {entry['check']} {entry['workload']} "
            f"{entry['reference']}: {entry['reason']}")
    if document["status"] == "no_drift":
        lines.append("Declared and actual state match on every checked field.")
    lines.append("Note: env/secret values were never read (names only); "
                 "evidence weight is a rule weight, not a probability.")
    return "\n".join(lines)
