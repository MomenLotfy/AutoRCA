# User Guide

## What AutoRCA does

You give AutoRCA real evidence from a failure - a traceback, a CI log,
a Kubernetes pod description and its previous container log, Docker
output, test output - and it answers one of three things:

1. **Diagnosed**: one root cause, the evidence that proves it, the
   rule that fired, contradicting evidence (or "none found"), other
   candidates considered, and deterministic fix guidance.
2. **Abstained**: the evidence does not prove a root cause. The
   report says why not and what evidence to collect next.
3. **Analysis failed**: the evidence itself could not be read or
   parsed. This is never disguised as an abstention.

The same inputs always produce the same result. Confidence is a
**rule weight**, not a measured probability; reports label it as such.

## How it helps your work

- **Faster triage**: instead of reading a 2,000-line CI log, you get
  the proven cause and the exact evidence lines.
- **No confident nonsense**: when a log only shows a symptom (tests
  failed, build failed), AutoRCA says exactly that and no more.
- **CI gating**: exit codes let a pipeline fail, warn, or continue
  based on diagnosed vs abstained.
- **Post-incident records**: JSON reports and opt-in redacted web
  history give an auditable trail without storing raw secrets.
- **Cross-service incidents**: a bundle can prove "the caller failed
  because the declared upstream was already down" - or abstain from
  causation when ordering, identity, or timing is unproven.
- **Fix suggestions**: every diagnosed report (CLI text/JSON, bundle
  per service, web, PR comment) carries deterministic, evidence-
  specific fix steps with `approval_required` set; AutoRCA never
  applies a fix. Patch-like guidance with placeholder values only
  appears with `--suggest-fix`. An abstention gets no suggestion.

## Install

    git clone https://github.com/MomenLotfy/AutoRCA.git
    cd AutoRCA
    ./install.sh

The checkout is the installation; upgrading is `git pull`. Or use the
published image, pinned by digest in production:

    docker run --rm ghcr.io/momenlotfy/autorca:0.4.0 --version

## First analysis: CLI

    autorca analyze --repo . --environment production \
      --traceback failure.txt

Kubernetes pod, collected for you (needs kubectl access):

    autorca k8s my-pod -n production

Saved evidence files:

    autorca analyze --repo . --environment production \
      --k8s-pod pod.json --docker-log previous.log

Machine-readable output: add `--format json`.

## First analysis: web

The web server refuses to start without allowed roots and a token;
see [RUNBOOK.md](RUNBOOK.md). In the UI you can point at evidence
files by path, or upload them (in-memory only, never written to
disk). The repo field is optional when evidence files are supplied.
Investigation history is opt-in and off by default.

## First analysis: GitHub Action

Use the composite action in your workflow with evidence file inputs;
outputs are `status`, `reason`, `root-cause`, and `report`. Inputs
and outputs are listed in [OPTIONS_REFERENCE.md](OPTIONS_REFERENCE.md).
GitLab and Jenkins templates exist but are **not tested on real
runners**; do not rely on them as proven.

## Reading a report

- **Root cause decision**: label, failure-type id (FT001-FT015),
  description, severity.
- **Confidence**: a rule weight (for example 0.55), never a percent
  probability.
- **Supporting evidence**: each item names its source and rule id.
- **Contradicting evidence**: always shown; "None found" when empty.
- **Other candidates**: hypotheses that lost, with their weights.
- **Why not / next step**: for abstentions, what was missing and what
  to collect.
- **Extraction summary**: last; full detail only when extraction
  failed. Missing evidence is "not obtained", never "absent".

## Optional LLM explanation

With `--llm` and the LLM environment variables set, an LLM may
explain the already-decided diagnosis in prose. It cannot change the
diagnosis, and its output is validated. Without it, you still get
deterministic guidance. See OPTIONS_REFERENCE for the variables.

## Diagnosis metrics and reports

Opt-in and local only. Set AUTORCA_METRICS_DIR to an absolute
directory and each analysis records one whitelisted line: timestamp,
duration, outcome (diagnosed, abstained, failed), failure type, source
kinds, environment. No evidence, paths, repo names, or secrets. This
covers CLI, web, and `autorca ci` / `autorca k8s` collection (through
the CLI, exactly once); a cross-service bundle records one aggregate
line per invocation. Commands that never reach analysis (validation
refusals, collection failures, a successful CI run) record nothing,
and a metrics failure only warns: it never changes a diagnosis, exit
code, or HTTP status. Unset means off: no file, no behavior change.

    autorca report [--days N] [--format text|json|markdown]

The report shows counts, diagnosis and abstention rates, median
duration, and top failure types. It also tracks recurrence: a
failure type diagnosed at least twice in the window is listed
with its count, share of diagnoses, first/last seen, a trend
(occurrences in the first vs second half of the window:
increasing, stable or decreasing) and the generic fix steps for
that type. Zero or one occurrence makes no recurrence claim,
and only the whitelisted metrics fields are used. Estimated time saved appears only
when you configure a baseline with --baseline-minutes N or
AUTORCA_METRICS_BASELINE_MINUTES, and is always labeled an estimate,
never a measurement.

## Incident memory

Opt-in and local only. Set AUTORCA_MEMORY_DIR to an absolute
directory and each diagnosed single-incident analysis records a
fingerprint: failure type, source kinds, environment, and key
evidence names only (for example the missing variable name) — never
raw evidence, paths, or secret values. Record what fixed it, either
at analysis time or afterwards:

    autorca analyze ... --resolution "restored the variable from the vault"
    autorca remember --resolution "restored the variable from the vault"

The note is redacted before storage. When a later diagnosis has the
same failure type and an overlapping evidence name, the report (text,
JSON, and the PR comment) says how many times it was seen before and
the last recorded resolution. No match or an abstention claims
nothing, and an abstention records nothing. Unset means off: no file,
no behavior change.

## Automatic evidence collection

    autorca k8s <pod> -n <namespace> [--context C] [--out DIR]
    autorca ci <run-id|run-url> [--repo owner/name] [--out DIR] [--format text|json]

Both collect read-only evidence (kubectl get/logs, gh run view) into a temporary directory, redact it, and analyze it immediately. --out keeps the evidence files. A successful CI run abstains with exit code 2; a missing run or missing/unauthenticated gh fails clearly with exit code 1. AutoRCA never reads or stores your GitHub token; gh keeps its own login.

## Pre-deploy drift check

Before a deploy, compare what you declared with what is running:

    autorca drift --declared deployment.yaml --live -n production --fail-on-drift
    autorca drift --declared compose.yaml --actual docker-inspect.json

It checks image tag, replicas, container and Service ports, env names, Secret/ConfigMap references, and resource limits/requests — read-only, and env/secret values are never read (names and key names only). Each finding shows the declared and actual values as evidence with an evidence weight (a rule weight, not a probability). A check that cannot be verified from the evidence given is listed as unverified and the run abstains (exit 2) rather than claiming a match; with --fail-on-drift, medium or high drift exits 1 so CI can gate on it. The full contract, snapshot mode, and honest scope limits are in DRIFT.md.
