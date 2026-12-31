# Scenarios

Each scenario: what happened, what evidence to collect, what AutoRCA
proves, and what it refuses to claim.

## 1. Kubernetes pod crash-looping on missing env (FT001)

Collect: `kubectl get pod NAME -o json` and the previous container
log, or run `autorca k8s NAME -n NAMESPACE`.
Proven when: the fatal log explicitly names the missing variable,
ends the log, and the pod termination proves the crash (Error, exit
code matching the runtime: 1, or 2 for Go panics).
Refused: ambiguous crashes (NullPointerException, TypeError on
undefined) abstain; a handled/default-value continuation abstains.

## 2. Node/Java/Go fatal log (FT002/FT003/FT009/FT010)

Same collection as scenario 1. The fatal block must end the log;
anything after it invalidates it. Two fatal blocks abstain.
EADDRINUSE diagnoses port conflict; recovery evidence after it is
contradicting evidence and can force abstention.

## 3. CI failure: missing required input/secret (FT008)

Collect the GitHub Actions job log. Proven shape:
`##[error]Input required and not supplied: NAME` at the tail.
The diagnosis says "input or secret" because the runner message does
not distinguish them. A present-but-empty value produces no such
line and abstains. GitLab/Jenkins shapes are untested.

## 4. CI failure: import error (FT004)

Proven: uncaught `ImportError: cannot import name 'X' from 'Y'
(/abs/path.py)` ending the evidence. The resolved path separates it
from FT002 (module not found). Circular imports and handled
fallbacks abstain.

## 5. Docker build failure (FT005)

Collect the build output as `--docker-log` or `--ci-log`.
Proven: final `failed to solve` line for a missing build-context
path or a failed build step, with no more precise cause marker in
the log. If pip says "no matching distribution", AutoRCA abstains
from FT005 so the precise cause is not swallowed. The claim is
"the build failed at this step/path", never why.

## 6. Test failure (FT006)

Collect pytest output as `--test-output`. Proven: summary is the
last meaningful line, N failed, exactly N distinct FAILED nodeids,
no collection or setup/teardown errors. Passing runs (including a
test that expects and catches a KeyError), collection errors, and
mixed failure+error abstain. The claim is "tests failed", never why.
FT006 diagnoses from test_output only, so a CI log keeps its cause
diagnosis instead of being stolen by the symptom.

## 7. OOMKilled (FT011)

Evidence: pod termination OOMKilled, optionally kernel log with the
same container id inside a 0-5 second window. Correlation is
exact-match only; a kernel OOM for a different container does not
prove this pod died of memory.

## 8. Image pull / missing ConfigMap / bad command / unschedulable

FT012-FT015 diagnose from pod status and events with exact reason
matching. A pod that later recovered is contradicting evidence.

## 9. Cross-service bundle (ADR 0018)

Bundle JSON: services with identity, sources, failure timestamps,
and declared dependencies. `explained_by` requires all of: declared
dependency, caller diagnosed FT009 naming the upstream host,
upstream independently diagnosed and not itself a symptom, correct
ordering, gap at most 300 seconds, exactly one candidate upstream.
Anything missing abstains from causation with a stated reason. The
root cause is the upstream diagnosis; the caller is explained-by,
not a second root.

## 10. Web upload and history

Upload pod JSON + previous log in the UI; analysis runs in memory,
nothing is written. With AUTORCA_HISTORY_DIR set, a redacted summary
(no raw content, paths, or secrets) is kept for the last 200
investigations. Storage failure never loses the diagnosis.

## 11. When AutoRCA abstains - and that is the feature

Truncated logs, handled errors, two competing causes at equal
weight, missing pod proof, symptom-only evidence: abstention with a
next step beats a confident wrong answer that sends you fixing the
wrong thing.
