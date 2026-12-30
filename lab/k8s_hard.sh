#!/usr/bin/env bash
cd "$(dirname "$0")/.." || exit 1
export KUBECONFIG=/tmp/autorca-lab.kubeconfig
kind create cluster --name autorca-lab --kubeconfig "$KUBECONFIG" --wait 120s || exit 1
trap 'kind delete cluster --name autorca-lab --kubeconfig "$KUBECONFIG"' EXIT
kubectl wait --for=create serviceaccount/default --timeout=60s
python3 - <<'PY' | kubectl apply -f -
import json
def c(code=None, name="app", **extra):
    d = {"name": name, "image": "python:3.12-alpine", **extra}
    if code:
        d["command"] = ["python", "-c", code]
    return d
sleep = "import time; time.sleep(3600)"
hog = "x = b'x' * (200*1024*1024)"
limit = {"limits": {"memory": "32Mi"}}
pods = {
    "dict-keyerror": {"containers": [c("{}['DATABASE_URL']")]},
    "handled-env": {"containers": [c("import os,sys,traceback\ntry:\n os.environ['API_TOKEN']\nexcept KeyError:\n traceback.print_exc()\nprint('continuing', file=sys.stderr)\nsys.exit(1)")]},
    "liveness": {"terminationGracePeriodSeconds": 1, "containers": [c(sleep, livenessProbe={"exec": {"command": ["false"]}, "periodSeconds": 5, "failureThreshold": 1})]},
    "sidecar-oom": {"containers": [c(sleep), c(hog, name="worker", resources=limit)]},
    "bad-command": {"containers": [c(command=["/app/start.sh"])]},
    "permission": {"containers": [c("open('/etc/autorca','w')", securityContext={"runAsUser": 1000})]},
    "db-down": {"containers": [c("import socket; socket.create_connection(('127.0.0.1', 5432))")]},
    "unschedulable": {"nodeSelector": {"disk": "none"}, "containers": [c(sleep)]},
}
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": n}, "spec": s} for n, s in pods.items()]}))
PY
echo "waiting for the failures to happen..."; sleep 150
printf '\n%-15s %-22s %-44s %s\n' SCENARIO EXPECTED AUTORCA VERDICT
score() {
  python3 -m collectors.k8s_collect "$1" --environment local --format json 2>/dev/null | python3 -c '
import json, sys
name, expected = sys.argv[1], sys.argv[2]
try:
    r = json.load(sys.stdin)
except ValueError:
    print(f"{name:<15} {expected:<22} {chr(45):<44} ERROR"); raise SystemExit
cause = r["root_cause"]
said = cause["label"] if cause else "abstain:" + r["reason_code"]
if cause:
    verdict = "CORRECT" if said == expected else "WRONG"
else:
    verdict = "CORRECT" if expected == "abstain" else "MISSED"
print(f"{name:<15} {expected:<22} {said:<44} {verdict}")
' "$1" "$2"
}
score dict-keyerror abstain
score handled-env abstain
score liveness failing_liveness_probe
score sidecar-oom container_memory_limit_oom
score bad-command bad_command
score permission permission_denied
score db-down dependency_unreachable
score unschedulable unschedulable_pod
