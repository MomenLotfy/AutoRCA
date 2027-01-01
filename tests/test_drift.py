"""Pre-deploy drift detection: declared vs actual, names only.

Positive cases prove each drift type fires with evidence; negative
cases prove matching state is silent, insufficient evidence abstains,
malformed input fails without echoing content, and no env/secret
value can reach a report.
"""
from __future__ import annotations

import json

import pytest

from collectors.drift_collect import run as drift_run
from drift.engine import (
    DriftInputError,
    build_report,
    parse_env_names,
    parse_snapshot,
    render_text,
)

SECRET_VALUE = "s3cr3t-value-that-must-never-appear-0123456789"

DECLARED = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: production}
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: web
          image: registry.example.com/web:1.4.0
          ports: [{containerPort: 8080}]
          env:
            - name: DATABASE_URL
              valueFrom:
                secretKeyRef: {name: web-secrets, key: database-url}
            - name: LOG_LEVEL
              value: info
          resources:
            limits: {cpu: "500m", memory: "512Mi"}
            requests: {cpu: "250m", memory: "256Mi"}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: production}
spec:
  selector: {app: web}
  ports: [{port: 80, targetPort: 8080}]
"""


def _actual(**overrides):
    doc = {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "production"},
        "spec": {"replicas": 3, "template": {"spec": {"containers": [{
            "name": "web", "image": "registry.example.com/web:1.4.0",
            "ports": [{"containerPort": 8080}],
            "env": [
                {"name": "DATABASE_URL", "valueFrom": {"secretKeyRef": {
                    "name": "web-secrets", "key": "database-url"}}},
                {"name": "LOG_LEVEL", "value": "debug"},
            ],
            "resources": {"limits": {"cpu": "0.5", "memory": "536870912"},
                          "requests": {"cpu": "250m", "memory": "256Mi"}},
        }]}}},
        "status": {"readyReplicas": 3},
    }
    service = {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "web", "namespace": "production"},
        "spec": {"selector": {"app": "web"},
                 "ports": [{"port": 80, "targetPort": 8080}]},
    }
    secret = {
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "web-secrets", "namespace": "production"},
        "data": {"database-url": SECRET_VALUE},
    }
    for key, value in overrides.items():
        if key == "container":
            doc["spec"]["template"]["spec"]["containers"][0].update(value)
        elif key == "replicas":
            doc["spec"]["replicas"] = value
        elif key == "ready":
            doc["status"]["readyReplicas"] = value
        elif key == "service_ports":
            service["spec"]["ports"] = value
        elif key == "secret":
            secret = value
    docs = [doc, service] + ([secret] if secret else [])
    return json.dumps({"kind": "List", "items": docs})


def _report(actual_text, complete=True, declared_text=DECLARED, **kwargs):
    return build_report(parse_snapshot([declared_text]),
                        parse_snapshot([actual_text],
                                       object_inventory_complete=complete),
                        **kwargs)


def _types(document):
    return [f["type"] for f in document["findings"]]


# --- matching / negative ---------------------------------------------------

def test_matching_state_is_no_drift():
    document = _report(_actual())
    assert document["status"] == "no_drift"
    assert document["findings"] == []
    assert document["unverified"] == []


def test_equivalent_quantities_and_image_forms_do_not_drift():
    declared = DECLARED.replace("registry.example.com/web:1.4.0", "web")
    actual = _actual(container={"image": "docker.io/library/web:latest"})
    document = _report(actual, declared_text=declared)
    assert "image_drift" not in _types(document)


def test_env_value_difference_is_not_drift_and_never_read():
    # LOG_LEVEL differs (info vs debug): values are out of scope by design.
    document = _report(_actual())
    assert "missing_env" not in _types(document)
    assert SECRET_VALUE not in json.dumps(document)
    assert SECRET_VALUE not in render_text(document)


# --- positive drift types ----------------------------------------------------

def test_image_tag_drift():
    document = _report(_actual(container={
        "image": "registry.example.com/web:1.3.2"}))
    finding = next(f for f in document["findings"] if f["type"] == "image_drift")
    assert finding["severity"] == "high"
    assert finding["declared"] == "registry.example.com/web:1.4.0"
    assert finding["actual"] == "registry.example.com/web:1.3.2"
    assert 0 < finding["evidence_weight"] <= 1


def test_replica_and_readiness_drift():
    document = _report(_actual(replicas=2, ready=1))
    assert "replica_drift" in _types(document)
    assert "replicas_not_ready" in _types(document)


def test_missing_env_name():
    container = {"env": [{"name": "DATABASE_URL", "valueFrom": {
        "secretKeyRef": {"name": "web-secrets", "key": "database-url"}}}]}
    document = _report(_actual(container=container))
    finding = next(f for f in document["findings"] if f["type"] == "missing_env")
    assert finding["declared"] == "LOG_LEVEL"
    assert finding["severity"] == "high"


def test_missing_secret_object_proven_by_complete_inventory():
    document = _report(_actual(secret=None), complete=True)
    assert "missing_secret_ref" in _types(document)


def test_missing_secret_key():
    secret = {"apiVersion": "v1", "kind": "Secret",
              "metadata": {"name": "web-secrets", "namespace": "production"},
              "data": {"other-key": SECRET_VALUE}}
    document = _report(_actual(secret=secret))
    assert "missing_secret_key" in _types(document)
    assert SECRET_VALUE not in json.dumps(document)


def test_port_and_service_port_drift():
    document = _report(_actual(container={"ports": [{"containerPort": 9090}]},
                               service_ports=[{"port": 81, "targetPort": 8080}]))
    types = _types(document)
    assert "missing_port" in types and "extra_port" in types
    assert "missing_service_port" in types and "extra_service_port" in types


def test_resource_limit_drift_and_missing_limit():
    drifted = _report(_actual(container={"resources": {
        "limits": {"cpu": "500m", "memory": "256Mi"},
        "requests": {"cpu": "250m", "memory": "256Mi"}}}))
    assert "resource_drift" in _types(drifted)
    missing = _report(_actual(container={"resources": {
        "requests": {"cpu": "250m", "memory": "256Mi"}}}))
    assert "missing_resource_limit" in _types(missing)


def test_missing_workload_and_service():
    document = _report(json.dumps({"kind": "List", "items": [{
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "other", "namespace": "production"},
        "spec": {"replicas": 1, "template": {"spec": {"containers": [
            {"name": "other", "image": "other:1"}]}}}}]}))
    types = _types(document)
    assert "missing_workload" in types
    assert "missing_service" in types
    assert "extra_workload" in types


def test_required_env_names_checked_by_name_only():
    names = parse_env_names(f"# required\nDATABASE_URL={SECRET_VALUE}\n"
                            "export FEATURE_FLAG\n")
    assert names == {"DATABASE_URL", "FEATURE_FLAG"}
    document = _report(_actual(), required_env_names=names)
    finding = next(f for f in document["findings"] if f["type"] == "missing_env")
    assert finding["declared"] == "FEATURE_FLAG"
    assert SECRET_VALUE not in json.dumps(document)


def test_compose_declared_vs_docker_inspect_actual():
    declared = """
services:
  web:
    image: web:2.0
    ports: ["8080:80"]
    environment:
      - DATABASE_URL
      - LOG_LEVEL=info
    deploy:
      replicas: 2
      resources:
        limits: {cpus: "0.50", memory: 512M}
"""
    actual = json.dumps([{
        "Name": "/project-web-1",
        "Config": {"Image": "web:1.9",
                   "Env": [f"DATABASE_URL={SECRET_VALUE}"],
                   "Labels": {"com.docker.compose.service": "web"},
                   "ExposedPorts": {"80/tcp": {}}},
        "HostConfig": {"Memory": 268435456, "NanoCpus": 500000000},
    }])
    document = build_report(parse_snapshot([declared]),
                            parse_snapshot([actual]))
    types = _types(document)
    assert "image_drift" in types
    assert "missing_env" in types          # LOG_LEVEL absent at runtime
    assert "resource_drift" in types       # memory limit halved
    assert SECRET_VALUE not in json.dumps(document)
    assert SECRET_VALUE not in render_text(document)


def test_findings_are_deterministic_and_sorted():
    actual = _actual(replicas=1, container={
        "image": "registry.example.com/web:0.1", "env": []})
    first = _report(actual)
    second = _report(actual)
    assert first == second
    assert [f["id"] for f in first["findings"]] == [
        f"DRIFT-{i:03d}" for i in range(1, len(first["findings"]) + 1)]
    ranks = [{"high": 0, "medium": 1, "low": 2}[f["severity"]]
             for f in first["findings"]]
    assert ranks == sorted(ranks)


# --- abstention / insufficient evidence --------------------------------------

def test_empty_declared_abstains():
    document = build_report(parse_snapshot([""]),
                            parse_snapshot([_actual()]))
    assert document["status"] == "abstained"


def test_empty_actual_abstains():
    document = _report("")
    assert document["status"] == "abstained"
    assert document["findings"] == []


def test_unverifiable_secret_ref_abstains_instead_of_claiming_match():
    # No Secret in the snapshot and no completeness assertion: the
    # reference can neither be proven present nor missing.
    document = _report(_actual(secret=None), complete=False)
    assert document["status"] == "abstained"
    assert "missing_secret_ref" not in _types(document)
    assert any(u["check"] == "secret_ref" for u in document["unverified"])


def test_duplicate_identity_abstains():
    document = build_report(parse_snapshot([DECLARED, DECLARED]),
                            parse_snapshot([_actual()]))
    assert document["status"] == "abstained"
    assert "duplicate" in document["reason"]


def test_unknown_kinds_only_abstains():
    declared = "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w}\n"
    document = build_report(parse_snapshot([declared]),
                            parse_snapshot([_actual()]))
    assert document["status"] == "abstained"
    assert document["summary"]["ignored_kinds"] == ["Widget"]


# --- malformed input ----------------------------------------------------------

@pytest.mark.parametrize("text", [
    "kind: Deployment\nmetadata: [unclosed",
    "- just\n- a\n- list\n",
    "kind: Deployment\nmetadata: {name: web}\nspec: not-a-mapping\n",
    "kind: Deployment\nmetadata: {name: web}\nspec:\n  replicas: many\n"
    "  template: {spec: {containers: [{name: web, image: web:1}]}}\n",
    "kind: Deployment\nmetadata: {name: web}\nspec:\n"
    "  template: {spec: {containers: [{name: web, image: web:1,"
    " ports: [{containerPort: 99999}]}]}}\n",
    "services:\n  web:\n    environment: 42\n",
])
def test_malformed_input_fails_without_echoing_content(text):
    with pytest.raises(DriftInputError) as caught:
        parse_snapshot([text + f"\n# {SECRET_VALUE}\n"])
    assert SECRET_VALUE not in str(caught.value)


def test_malformed_env_names_line_fails():
    with pytest.raises(DriftInputError):
        parse_env_names("not a name!\n")


# --- CLI / collector ------------------------------------------------------------

def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_cli_no_drift_exit_zero(tmp_path, capsys):
    declared = _write(tmp_path, "declared.yaml", DECLARED)
    actual = _write(tmp_path, "actual.json", _actual())
    code = drift_run(["--declared", declared, "--actual", actual,
                      "--actual-includes-objects", "--format", "json",
                      "--fail-on-drift"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["status"] == "no_drift"


def test_cli_drift_gates_only_with_flag(tmp_path, capsys):
    declared = _write(tmp_path, "declared.yaml", DECLARED)
    actual = _write(tmp_path, "actual.json",
                    _actual(container={"image": "registry.example.com/web:1.0"}))
    base = ["--declared", declared, "--actual", actual,
            "--actual-includes-objects"]
    assert drift_run(base) == 0                      # report only
    capsys.readouterr()
    assert drift_run(base + ["--fail-on-drift"]) == 1  # CI gate
    out = capsys.readouterr().out
    assert "image_drift" in out and SECRET_VALUE not in out


def test_cli_abstain_exit_two_and_usage_exit_64(tmp_path, capsys):
    declared = _write(tmp_path, "declared.yaml", DECLARED)
    empty = _write(tmp_path, "empty.yaml", "")
    assert drift_run(["--declared", declared, "--actual", empty]) == 2
    capsys.readouterr()
    assert drift_run(["--declared", declared]) == 64
    assert drift_run(["--declared", declared, "--actual", empty,
                      "--live"]) == 64


def test_cli_malformed_file_exit_one_without_leak(tmp_path, capsys):
    declared = _write(tmp_path, "declared.yaml",
                      f"kind: Deployment\nmetadata: [broken {SECRET_VALUE}\n")
    actual = _write(tmp_path, "actual.json", _actual())
    assert drift_run(["--declared", declared, "--actual", actual]) == 1
    captured = capsys.readouterr()
    assert SECRET_VALUE not in captured.out + captured.err


def test_cli_live_mode_uses_get_only_and_name_only_for_secrets(
        tmp_path, capsys):
    declared = _write(tmp_path, "declared.yaml", DECLARED)
    calls = []

    class Done:
        def __init__(self, returncode, stdout="", stderr=""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_kubectl(context, *args):
        calls.append(args)
        if args[:2] == ("get", "deployment"):
            items = json.loads(_actual())["items"]
            return Done(0, json.dumps(items[0]))
        if args[:2] == ("get", "service"):
            items = json.loads(_actual())["items"]
            return Done(0, json.dumps(items[1]))
        if args[:2] == ("get", "secret"):
            assert args[-2:] == ("-o", "name")  # existence only, no values
            return Done(1, stderr='Error from server (NotFound): '
                                  'secrets "web-secrets" not found')
        raise AssertionError(args)

    code = drift_run(["--declared", declared, "--live", "-n", "production",
                      "--format", "json", "--fail-on-drift"],
                     kubectl=fake_kubectl)
    document = json.loads(capsys.readouterr().out)
    assert code == 1
    assert "missing_secret_ref" in _types(document)
    assert all(call[0] == "get" for call in calls)
    assert SECRET_VALUE not in json.dumps(document)


def test_cli_live_rejects_compose_declared(tmp_path, capsys):
    declared = _write(tmp_path, "compose.yaml",
                      "services:\n  web:\n    image: web:1\n")
    code = drift_run(["--declared", declared, "--live"],
                     kubectl=lambda *a: pytest.fail("kubectl must not run"))
    assert code == 1
    assert "Kubernetes" in capsys.readouterr().err
