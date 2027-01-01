# Options Reference

Every option, explained. If an option is not listed here, it does not
exist; a docs-contract test fails if these docs name a flag or
variable the code does not have.

## CLI: autorca

    autorca --version        print "autorca 0.4.0"
    autorca k8s <pod> [-n NAMESPACE]
    autorca drift --declared FILE (--actual FILE | --live) [options]
    autorca analyze [options]
    autorca report [--days N]
    autorca remember --resolution TEXT [--failure-type FTnnn]

`k8s` collects pod JSON, events, and the previous container log via
kubectl, then analyzes. If the previous log is unavailable, the
collector falls back to current logs and never treats the
"unable to retrieve container logs" sentinel as evidence.

## CLI: autorca analyze

| Flag | Meaning |
|---|---|
| --repo PATH | Local git repository. Required on CLI; used for the diff. |
| --allow-root PATH | Directory the tool may read from. Repeatable. Defaults to the repo only; nothing else is readable unless listed. |
| --max-file-bytes N | Largest file read (default 8 MiB; hard ceiling 64 MiB). |
| --print-roots | Print allowed roots for this command and exit. |
| --environment {local,staging,production} | Where the failure happened; affects severity and context proof. |
| --commit SHA | Commit to diff (defaults to last commit). |
| --traceback FILE | Python traceback / log file. |
| --docker-log FILE | Docker or container output (Node/Java/Go fatal logs, docker build output). |
| --docker-events FILE | Output of docker events in JSON-lines form. |
| --kernel-log FILE | Output of journalctl -k -o short-unix (OOM evidence). |
| --k8s-pod FILE | Output of kubectl get pod NAME -o json. |
| --k8s-events FILE | Output of kubectl get events -o json. |
| --ci-log FILE | CI log file (GitHub Actions shapes proven; see limitations). |
| --test-output FILE | pytest output file (FT006). |
| --bundle FILE | Cross-service evidence bundle JSON (ADR 0018). Mutually exclusive with single-incident sources. |
| --full-name ORG/REPO | Repository full name for the report. |
| --no-diff | Skip collecting a git diff entirely. |
| --format {text,json} | Report format. JSON schema_version 1, additive fields. |
| --llm | Generate and validate an LLM explanation; requires LLM variables. |
| --suggest-fix | Include patch-like fix guidance with placeholder values only (single-incident and bundle reports); a human must approve before applying anything. Fix steps themselves appear in text/JSON, bundle, web and PR-comment reports whenever a diagnosis exists. |
| --resolution TEXT | Resolution note stored with this diagnosed incident in opt-in incident memory (needs AUTORCA_MEMORY_DIR); redacted before storage. Single-incident analyze only. |

## CLI: autorca remember

    autorca remember --resolution TEXT [--failure-type FTnnn]

Attaches a resolution note (redacted before storage) to the most
recent incident recorded in opt-in incident memory, or to the most
recent incident of the given failure type. Fails clearly when memory
is off or nothing has been recorded yet.

## CLI: autorca drift

Pre-deploy drift: declared config vs actual runtime state,
read-only, env/secret names only (values are never read). See
DRIFT.md for the full contract.

| Flag | Meaning |
|---|---|
| --declared FILE | Declared k8s manifests or compose YAML. Repeatable, required. |
| --actual FILE | Actual snapshot: kubectl get output, compose YAML, or docker inspect JSON. Repeatable. |
| --live | Read actual state with kubectl get (read-only); Secret/ConfigMap existence via -o name only. |
| -n / --namespace NAME | Namespace for --live (default default). |
| --context NAME | kubectl context for --live. |
| --env-names FILE | Required env names, one per line; values after = are discarded unread. |
| --actual-includes-objects | Assert the --actual snapshot holds the full Secret/ConfigMap inventory, so absence is proven missing. |
| --allow-root PATH | Directory the tool may read from. Repeatable; defaults to the given files' directories. |
| --max-file-bytes N | Largest file read (default 8 MiB; hard ceiling 64 MiB). |
| --format {text,json} | Report format. |
| --fail-on-drift | CI gate: exit 1 on medium/high drift; low findings only report. |

Drift exit codes: 0 no drift (or drift reported without
--fail-on-drift), 1 gated drift or operational failure (the
printed status distinguishes them), 2 abstained (insufficient
evidence), 64 usage error.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Diagnosed. |
| 2 | Abstained: evidence insufficient or conflicting. |
| 1 | Analysis failed, or a runtime failure. |
| 3 | Unsupported platform. |
| 64 | Usage error (bad flags). |

## Web fields (POST /api/analyze)

JSON body, or multipart/form-data when uploading. Path fields:
`repo` (optional when evidence is supplied), `environment`,
`commit`, `full_name`, `no_diff`, and one field per source:
`traceback`, `docker_log`, `ci_log`, `test_output`, `k8s_pod`,
`k8s_events`, `docker_events`, `kernel_log`.
Upload fields are the same names plus `_file` (for example
`k8s_pod_file`). Uploads are memory-only, per-file capped, archives
and binaries refused, and a path plus upload for the same source is
a 400. Wrong types are a 400, never silently coerced.
GET /api/history and GET /api/history/<id> exist only when history
is enabled; otherwise 404 after auth.

## Environment variables

| Variable | Meaning |
|---|---|
| AUTORCA_ALLOWED_ROOTS | Mandatory for web: directories the server may read. Refuses to start without it. |
| AUTORCA_WEB_TOKEN | Web auth token (prefer the file form). |
| AUTORCA_WEB_TOKEN_FILE | File containing the web token (0600). |
| AUTORCA_WEB_HOST / AUTORCA_WEB_PORT | Web bind address and port. |
| AUTORCA_HISTORY_DIR | Opt-in redacted history directory; unset means off. |
| AUTORCA_METRICS_DIR | Opt-in local diagnosis metrics directory (absolute); unset means off. One whitelisted record per analysis (CLI, web, ci/k8s collect; bundle = one aggregate): timestamp, duration, outcome, failure type, source kinds, environment only. Recording failure warns, never masks the result. |
| AUTORCA_METRICS_BASELINE_MINUTES | Owner baseline minutes per diagnosis; enables the labeled time-saved estimate in reports. |
| AUTORCA_MEMORY_DIR | Opt-in local incident memory directory (absolute); unset means off. One whitelisted fingerprint per diagnosed single-incident CLI or web analysis: timestamp, failure type, source kinds, environment, key evidence names only, plus an optional redacted owner resolution. A later diagnosis with the same failure type and an overlapping evidence name reports seen-before count and last resolution. Recording failure warns, never masks the result. |
| AUTORCA_MAX_FILE_BYTES | Per-file read cap (ceiling 64 MiB). |
| AUTORCA_RATE_LIMIT / AUTORCA_RATE_WINDOW_SECONDS | Web rate limit tuning. |
| AUTORCA_LLM_API_KEY / AUTORCA_LLM_MODEL / AUTORCA_LLM_BASE_URL | Optional LLM explanation endpoint. All three configure it; the LLM only explains. |
| AUTORCA_GIT_DIRS | Extra git directories for diff collection. |

Action-internal variables (set by action.yml, not by users):
AUTORCA_REPO, AUTORCA_TRACEBACK, AUTORCA_DOCKER_LOG,
AUTORCA_DOCKER_EVENTS, AUTORCA_KERNEL_LOG, AUTORCA_K8S_EVENTS,
AUTORCA_K8S_POD, AUTORCA_CI_LOG, AUTORCA_ENVIRONMENT, AUTORCA_DIFF,
AUTORCA_FAIL_ON_ABSTAIN, AUTORCA_COMMENT_ON_PR, AUTORCA_REPORT.

## GitHub Action

Inputs: `traceback`, `docker-log`, `docker-events`, `kernel-log`,
`k8s-events`, `k8s-pod`, `ci-log`, `environment` (default
production), `diff` (default true, needs fetch-depth 2),
`fail-on-abstain` (default false), `comment-on-pr` (default false; posts or updates one marked diagnosis comment on the pull request, needs `pull-requests: write` on that job and `GH_TOKEN` in env; outside a PR it is a no-op).
Outputs: `status`, `reason`, `root-cause`, `report`.

## Automatic evidence collection

    autorca k8s <pod> -n <namespace> [--context C] [--out DIR]
    autorca ci <run-id|run-url> [--repo owner/name] [--out DIR] [--format text|json]

Both collect read-only evidence (kubectl get/logs, gh run view) into a temporary directory, redact it, and analyze it immediately. --out keeps the evidence files. A successful CI run abstains with exit code 2; a missing run or missing/unauthenticated gh fails clearly with exit code 1. AutoRCA never reads or stores your GitHub token; gh keeps its own login.
