#!/usr/bin/env bash
cd "$(dirname "$0")/.." || exit 1
export KUBECONFIG=/tmp/autorca-lab.kubeconfig
OUT=~/autorca-recordings/lang
rm -rf "$OUT"; mkdir -p "$OUT"
kind create cluster --name autorca-lab --kubeconfig "$KUBECONFIG" --wait 120s || exit 1
trap 'kind delete cluster --name autorca-lab --kubeconfig "$KUBECONFIG"' EXIT
kubectl wait --for=create serviceaccount/default --timeout=60s
python3 - <<'PY' | kubectl apply -f -
import json
def pod(name, spec_extra, container):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
            "spec": {"containers": [{"name": "app", **container}], **spec_extra}}
user = {"securityContext": {"runAsUser": 1000}}
def node(code):
    return {"image": "node:22-alpine", "command": ["node", "-e", code]}
def java(body):
    src = "import java.io.*; import java.net.*; public class Main { public static void main(String[] a) throws Exception { " + body + " } }"
    return {"image": "eclipse-temurin:21-jdk-alpine", "env": [{"name": "SRC", "value": src}],
            "command": ["sh", "-c", 'printf %s "$SRC" > /tmp/Main.java && exec java /tmp/Main.java']}
def go(imports, body):
    src = "package main\nimport (" + ";".join(f'"{i}"' for i in imports) + ")\nfunc main() {\n" + body + "\n}\n"
    return {"image": "golang:1.23-alpine",
            "env": [{"name": "SRC", "value": src}, {"name": "HOME", "value": "/tmp"}, {"name": "GOCACHE", "value": "/tmp/c"}],
            "command": ["sh", "-c", 'printf %s "$SRC" > /tmp/main.go && go build -o /tmp/app /tmp/main.go && exec /tmp/app']}
items = [
    pod("node-dep", {}, node("require('express')")),
    pod("node-port", {}, node("const n=require('net'); n.createServer().listen(8000, () => n.createServer().listen(8000))")),
    pod("node-refused", {}, node("require('net').connect(5432, '127.0.0.1')")),
    pod("node-denied", user, node("require('fs').writeFileSync('/etc/autorca', 'x')")),
    pod("node-env", {}, node("if (!process.env.DATABASE_URL) throw new Error('Missing required environment variable: DATABASE_URL')")),
    pod("java-dep", {}, java('Class.forName("org.postgresql.Driver");')),
    pod("java-port", {}, java("new ServerSocket(8000); new ServerSocket(8000);")),
    pod("java-refused", {}, java('new Socket("127.0.0.1", 5432);')),
    pod("java-denied", user, java('new FileOutputStream("/etc/autorca");')),
    pod("java-env", {}, java('if (System.getenv("DATABASE_URL") == null) throw new IllegalStateException("Missing required environment variable: DATABASE_URL");')),
    pod("go-port", {}, go(["net"], 'net.Listen("tcp", ":8000"); if _, e := net.Listen("tcp", ":8000"); e != nil { panic(e) }')),
    pod("go-refused", {}, go(["log", "net"], 'if _, e := net.Dial("tcp", "127.0.0.1:5432"); e != nil { log.Fatal(e) }')),
    pod("go-denied", user, go(["os"], 'if _, e := os.Create("/etc/autorca"); e != nil { panic(e) }')),
    pod("go-env", {}, go(["log", "os"], 'if os.Getenv("DATABASE_URL") == "" { log.Fatalf("missing required environment variable: DATABASE_URL") }')),
    pod("py-import", {}, {"image": "python:3.12-slim",
        "command": ["python3", "-c", "from collections import Mapping"]}),
]
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
PY
echo "waiting for every pod to crash once (images download first)..."
for i in $(seq 1 90); do
  left=$(kubectl get pods -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{"\n"}{end}' | grep -cE '^(0)?$')
  echo "  still waiting: $left"; [ "$left" = 0 ] && break; sleep 10
done
printf '\n%-14s %-24s %-40s %s\n' SCENARIO EXPECTED AUTORCA VERDICT
score() {
  python3 -m collectors.k8s_collect "$1" --environment local --format json --out "$OUT/$1" 2>/dev/null | python3 -c '
import json, sys
name, expected = sys.argv[1], sys.argv[2]
try:
    r = json.load(sys.stdin)
except ValueError:
    print(f"{name:<14} {expected:<24} {chr(45):<40} ERROR"); raise SystemExit
cause = r["root_cause"]
said = cause["label"] if cause else "abstain:" + r["reason_code"]
verdict = ("CORRECT" if said == expected else "WRONG") if cause else "MISSED"
print(f"{name:<14} {expected:<24} {said:<40} {verdict}")
' "$1" "$2"
}
for lang in node java go; do
  [ $lang = go ] || score $lang-dep missing_dependency
  score $lang-port port_conflict
  score $lang-refused dependency_unreachable
  score $lang-denied permission_denied
  score $lang-env missing_environment_variable
done
score py-import import_error
cd ~/autorca-recordings && rm -f ~/autorca-lang.zip && zip -qr ~/autorca-lang.zip lang && ls -lh ~/autorca-lang.zip
echo "ALL DONE"
