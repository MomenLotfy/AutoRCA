# Changelog

All notable changes to AutoRCA are recorded here, newest first.
The format follows Keep a Changelog, and versions follow Semantic
Versioning. The version lives in version.py only; see
docs/RELEASING.md for the release process. Rules-config, JSON
report schema and corpus schema are versioned separately.

## [Unreleased]

## [0.4.0] - 2027-01-01

### Added

- Auto Analyze in the web UI: one local path or `owner/repository`, read-only collection from GitHub, Docker, Kubernetes, and local evidence files, per-source collected/unavailable reporting, project-related workload selection, older failed GitHub runs tried on abstention, and a clear abstention display. GitHub web integration lists recent failed runs or diagnoses a pasted run URL/id via the machine's `gh`; no GitHub token is entered, read, or stored, and the local repository option remains.
- Web UI reorganized into scenario tabs (Auto / GitHub / Manual evidence / Report & history) with the approved prototype layout, seen-before and diagnosis-report panels, and tilde expansion for local paths.
- PR diagnosis comment (opt-in `comment-on-pr`, off by default): one self-updating comment with the diagnosis or honest abstention, evidence, rule weight, and fix steps.
- Diagnosis metrics and `autorca report` (opt-in `AUTORCA_METRICS_DIR`): counts, diagnosis/abstention rates, median duration, top failure types, and recurrence tracking for failure types diagnosed at least twice; estimated time saved only with an owner baseline and labeled an estimate.
- Deterministic fix suggestion for FT001-FT015 in text, JSON, bundle, PR comment, and web reports; patch-like guidance only with `--suggest-fix` and explicit placeholders. AutoRCA never applies a fix itself.

- Incident memory (opt-in, AUTORCA_MEMORY_DIR): diagnosed
  single-incident analyses record a whitelisted fingerprint
  (failure type, source kinds, environment, key evidence names
  only) plus an optional redacted owner resolution
  (`analyze --resolution` or `autorca remember`). A later diagnosis
  with the same failure type and an overlapping evidence name
  reports seen-before count and last resolution in text, JSON and
  PR-comment reports; no match or an abstention claims nothing.
  Diagnosis rules, corpus, and baseline are untouched.
- Pre-deploy drift detection: `autorca drift` compares declared
  config (Kubernetes manifests or compose) with actual runtime
  state (saved snapshot, docker inspect output, or read-only
  live `kubectl get`) and reports deterministic findings with
  evidence: image tag, replicas, container/Service ports, env
  names, Secret/ConfigMap references, and resource
  limits/requests. Env and secret values are never read (names
  and key names only; live Secret/ConfigMap existence is probed
  with `-o name`). Unverifiable checks abstain instead of
  silently matching; `--fail-on-drift` gates CI on medium/high
  drift. Diagnosis rules, corpus, and baseline are untouched.

### Fixed

- Audit fixes: `drift/` is now copied into the Docker image,
  Auto Analyze and the web endpoints are documented, an
  `open_dir` file-descriptor leak in auto-analyze is closed,
  GitHub/auto collection runs under an overall time budget, CI
  reports coverage, and unused files/imports were removed.

## [0.3.0] - 2026-12-31

### Added

- FT004 import error and FT008 missing required input/secret
  (GitHub Actions; the runner message does not distinguish a secret
  from a plain input, and the diagnosis says so), from real lab and
  Actions recordings.
- test_output source with FT006 test failure: claims only that
  tests failed, never why; collection and setup errors abstain.
  FT006 diagnoses from test_output only, never from a CI log, so a
  symptom cannot steal a deeper cause in the same source.
- FT005 narrow Docker build failure: build-context and build-step
  shapes only, abstaining when a more precise cause marker is
  present. All FT001-FT015 are now implemented.
- Cross-service bundle correlation (ADR 0018): explained_by only
  with a declared dependency, host-named FT009 evidence, an
  independently diagnosed upstream, correct ordering within 300
  seconds, and exactly one candidate. Web bundle input is deferred.
- GitHub CI auto-collect: autorca ci <run-id|url> fetches a failed
  run's logs with the user's gh (read-only, no token read or
  stored), redacts them, and analyzes immediately. A successful
  run abstains; a missing run or unauthenticated gh fails clearly.
- Complete documentation in docs/ (user guide, options reference,
  scenarios, architecture, evidence and abstention, evaluation,
  FAQ) and a professional English README, guarded by docs-contract
  tests.
- Professional two-column web UI with animations, same sections,
  fields, endpoints and security posture; no external libraries,
  confidence still a decimal rule weight.

### Notes

- Corpus at this release: 74 labeled incidents plus 2 recorded
  cross-service bundles; rules-config-v12. False diagnosis remains
  zero on the evaluation gate; confidence remains a rule weight,
  not a measured probability.
- Honest limitations: no independent test on real work failures
  yet, GitLab/Jenkins templates have not run on real runners, and
  AWS/metrics/database sources do not exist. The Docker image is
  published to GHCR only when this release's tag is pushed.

## [0.2.0] - 2026-12-30

First tagged release. Version 0.1.0 existed only as a hardcoded
string in the source; it was never tagged or released.

### Added

- Node, Java and Go fatal-log diagnosis in Kubernetes evidence,
  requiring crashed-pod proof with the matching exit code; ambiguous
  crashes abstain.
- Missing-environment-variable diagnosis for Node, Java and Go when
  the application fails with an explicit message naming the variable
  and the pod crash is proven.
- Clearer incident report: verdict first with failure-type id,
  confidence labeled as a rule weight (not a probability),
  contradicting evidence, other candidates, why-not for abstentions,
  and a deterministic next step. JSON gains additive fields;
  schema version stays 1.
- Web evidence parity: Kubernetes pod/events, Docker events and
  kernel log by server path or in-memory multipart upload, with the
  repository optional when evidence is supplied. Uploads are never
  written to disk.
- Opt-in redacted investigation history for the web app
  (AUTORCA_HISTORY_DIR, off by default, last 200 records, 0600).
- Subprocess registry for verified git cleanup on web shutdown
  (TD-011); the shutdown report states only verified results.
- Reproducible performance measurements (lab/perf_measure.py) with
  dated runs in docs/PERFORMANCE.md.

### Fixed

- The Kubernetes collector no longer treats the
  "unable to retrieve container logs" sentinel as log evidence; it
  falls back to current logs or collects no log.

### Performance

- Large-log prefilters: necessary-condition literal gates in
  redaction and extractors. An 8 MiB benign log went from 8383 ms to
  395 ms median on the owner's machine, with byte-identical outputs
  and no evaluation-gate diff.

### Notes

- Corpus at this release: 63 labeled incidents; correct diagnosis
  37, incorrect abstention 0.1395, false diagnosis zero. Confidence
  remains a rule weight, not a measured probability.
- The Docker image is published to GHCR
  (ghcr.io/momenlotfy/autorca) only when a release tag is pushed;
  the first publish is this release's tag. The GitLab/Jenkins
  templates have not run on real runners; that is tracked as a
  follow-up, not claimed here.
