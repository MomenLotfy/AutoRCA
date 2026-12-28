#!/usr/bin/env bash
# Real failures on a throwaway kind cluster, then AutoRCA scored against the known cause.
cd "$(dirname "$0")/.." || exit 1
export KUBECONFIG=/tmp/autorca-lab.kubeconfig
kind create cluster --name autorca-lab --kubeconfig "$KUBECONFIG" --wait 120s || exit 1
trap 'kind delete cluster --name autorca-lab --kubeconfig "$KUBECONFIG"' EXIT
kubectl wait --for=create serviceaccount/default --timeout=60s

pod() {  # name, python code as a JSON string, extra container fields, image
kubectl apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $1}
spec:
  containers:
  - name: app
    image: ${4:-python:3.12-alpine}
    command: ["python", "-c", $2]
    $3
YAML
}
pod oom '"x = b\"x\" * (200*1024*1024)"' 'resources: {limits: {memory: 32Mi}}'
pod missing-dep '"import flask_sqlalchemy"' ''
pod missing-env '"import os; os.environ[\"DATABASE_URL\"]"' ''
pod port-busy '"import socket; a=socket.socket(); a.bind((\"0.0.0.0\",8000)); a.listen(); socket.socket().bind((\"0.0.0.0\",8000))"' ''
pod exit137 '"raise SystemExit(137)"' ''
pod bad-image '"print(1)"' '' 'python:no-such-tag-autorca'
pod missing-config '"print(1)"' 'envFrom: [{configMapRef: {name: not-there}}]'
pod healthy '"import time; time.sleep(3600)"' ''
echo "waiting for the failures to happen..."; sleep 150

printf '\n%-15s %-26s %-44s %s\n' SCENARIO EXPECTED AUTORCA VERDICT
score() {  # pod, expected root-cause label or "abstain", or "unsupported:<real cause>"
  report=$(python3 -m collectors.k8s_collect "$1" --environment local --format json 2>/dev/null)
  printf '%s' "$report" | python3 -c '
import json, sys
name, expected = sys.argv[1], sys.argv[2]
try:
    r = json.load(sys.stdin)
except ValueError:
    print(f"{name:<15} {expected:<26} {chr(45):<44} ERROR"); raise SystemExit
said = r["root_cause"]["label"] if r["root_cause"] else "abstain:" + r["reason_code"]
gave = r["root_cause"] is not None
if gave:
    verdict = "CORRECT" if said == expected else "WRONG"
elif expected == "abstain":
    verdict = "CORRECT"
else:
    verdict = "MISSED"
print(f"{name:<15} {expected:<26} {said:<44} {verdict}")
' "$1" "$2"
}
score oom container_memory_limit_oom
score missing-dep missing_dependency
score missing-env missing_environment_variable
score port-busy port_conflict
score exit137 abstain
score bad-image image_pull_failure
score missing-config missing_config_object
score healthy abstain
