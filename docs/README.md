# AutoRCA Documentation

AutoRCA is a deterministic root-cause analysis engine for CI/CD and
Kubernetes failures. The deterministic engine decides, the evidence
justifies, and the LLM (optional) only explains. When evidence is
insufficient, AutoRCA abstains instead of guessing: a wrong diagnosis
is worse than no diagnosis.

Current version: 0.4.0. Rules config: rules-config-v12.
Corpus: 74 recorded/hand-shaped incidents. All failure types
FT001-FT015 are implemented.

## Start here

- [USER_GUIDE.md](USER_GUIDE.md) - what AutoRCA does, who it helps,
  installation, and your first analysis in each interface.
- [OPTIONS_REFERENCE.md](OPTIONS_REFERENCE.md) - every CLI flag,
  web field, environment variable, GitHub Action input/output, and
  exit code, explained one by one.
- [SCENARIOS.md](SCENARIOS.md) - detailed worked scenarios:
  Kubernetes crash, CI failure, Docker build, test failure,
  cross-service bundle, web upload and history.
- [ARCHITECTURE.md](ARCHITECTURE.md) - how the engine works inside:
  collectors, extractors, correlation, rules, decision, reporting.
- [EVIDENCE_AND_ABSTENTION.md](EVIDENCE_AND_ABSTENTION.md) - the
  evidence standard for every failure type FT001-FT015 and exactly
  when AutoRCA abstains.
- [EVALUATION.md](EVALUATION.md) - corpus, baseline, gate, labs, and
  how quality is measured without claiming more than was measured.
- [FAQ.md](FAQ.md) - common questions and honest limitations.

## Existing operational docs

- [RUNBOOK.md](RUNBOOK.md) - operating the web server and image:
  token, allowed roots, history, limits, troubleshooting.
- [RELEASING.md](RELEASING.md) - versioning and release checklist.
- [PERFORMANCE.md](PERFORMANCE.md) - dated performance measurements.
- [EVALUATION_BASELINE.md](EVALUATION_BASELINE.md) - baseline
  transition history with hashes.
- [SECURITY_FILE_ACCESS.md](SECURITY_FILE_ACCESS.md) - file access
  policy design.
- [TECHNICAL_DEBT.md](TECHNICAL_DEBT.md) - known debt, honestly kept.
- [adr/](adr/) - architecture decision records 0001-0018.
