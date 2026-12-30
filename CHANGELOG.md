# Changelog

All notable changes to AutoRCA are recorded here, newest first.
The format follows Keep a Changelog, and versions follow Semantic
Versioning. The version lives in version.py only; see
docs/RELEASING.md for the release process. Rules-config, JSON
report schema and corpus schema are versioned separately.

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
