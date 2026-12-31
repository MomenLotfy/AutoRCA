# Architecture

Pipeline, in order. Every stage is deterministic; the LLM is outside
the decision path.

1. **Collectors** gather evidence: git diff, Kubernetes pod/events/
   previous log (with sentinel-safe fallback), Docker events, kernel
   log. File access goes through an allowlist policy: component-wise
   no-follow opens, per-file size caps, uniform denial with no
   existence oracle. See SECURITY_FILE_ACCESS.md.
2. **Redaction** runs before extraction: secrets are removed from
   evidence text with literal prefilters so large logs stay fast
   (8 MiB log: 8383 ms to 395 ms median, see PERFORMANCE.md).
3. **Extractors** turn each source into typed observations. Each
   extractor enforces its evidence standard at extraction time:
   fatal block at the tail, exact shapes, counts that must agree.
   New observation kinds must be registered in the extractor base
   and the observation schema, or extraction fails honestly.
4. **Correlation** joins observations exactly: pod crash proof
   (termination reason + exit code, 2 for Go panics), OOM container
   id + bounded window, cross-service bundle rules (ADR 0018).
   No fuzzy matching, no time guessing.
5. **Rule engine** applies rules-config-v12: first match wins per
   hypothesis, corroboration weights, contradiction rules. A symptom
   diagnosis never competes with a cause diagnosis in the same
   source at equal weight.
6. **Decision**: diagnosed, abstained (with sufficiency detail:
   no matching evidence, min gap, decisive contradiction, and so
   on), or analysis failed. Exit codes 0/2/1/3/64.
7. **Reporting**: text and JSON (schema_version 1, additive).
   Confidence is labeled a rule weight everywhere it appears.
8. **Optional LLM explanation**: validated prose about the decided
   diagnosis only. It cannot create, change, or rescue a diagnosis.

Interfaces: CLI, web (stdlib HTTP server, token auth, allowed
roots, rate limit, in-memory upload, opt-in redacted history),
GitHub Action, Docker image (digest-pinned base, allowlist copy,
non-root, no kubectl inside), cross-service bundle CLI.

Design decisions live in adr/ (0001-0018). Changing an ADR decision
requires explicit approval and a new record.
