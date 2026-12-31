# ADR 0018: Cross-service evidence bundle and explained-by correlation

Status: proposed (Wave 7d). Owner approval required before code lands;
this ADR is a new decision, it changes no earlier ADR.

## Context

Single-incident analysis diagnoses one service at a time. When an
upstream service fails and its caller then logs connection refused,
each incident is diagnosed alone and nothing states the relationship.
Claiming causation from time proximity is exactly the wrong diagnosis
this engine refuses (ADR 0015 abstention contract).

## Decision

1. Additive bundle input (schema_version 1): per-service evidence
   sources with service identity, failure_at/collected_at timestamps,
   and declared dependencies (from, to, host). No declared dependency,
   no causation claim, ever.
2. Each service is diagnosed by the unchanged single-incident
   pipeline. Bundle analysis never changes a per-service diagnosis,
   rules, taxonomy, corpus, or baseline.
3. explained_by is claimed only when all hold: declared dependency;
   caller diagnosed dependency_unreachable (FT009) and its evidence
   names the declared upstream host; upstream independently diagnosed
   with a root-cause label (not itself dependency_unreachable);
   upstream failure_at <= caller failure_at with gap <= 300s; exactly
   one candidate upstream for the caller. Identity + bounded window +
   ordering, following the container-OOM correlation precedent.
4. Otherwise causation abstains with a stated reason and both
   diagnoses are reported. Coincidence, reversed ordering, healthy
   upstream, unnamed host, missing timestamps, and multiple candidate
   upstreams all abstain.
5. Root cause stays the upstream diagnosis; the caller is reported as
   explained-by, not as a second root cause. CLI exit codes: 0 when
   a root cause is identified via explained_by, 2 when causation
   abstains, 1 on bundle/analysis failure, 64 usage error.
6. Timestamp assumption, stated in every bundle report: failure_at
   values come from one cluster/clock domain (same-cluster
   collection). Cross-machine clock skew is out of scope; bundles
   without timestamps abstain on causation.
7. Access boundary unchanged: bundle parsing/correlation is a pure
   module with no file/network/subprocess access; the CLI reads the
   bundle through the existing access policy and size caps. Web
   bundle input is deferred and not claimed until implemented with
   the same caps and auth contract.

## Consequences

- New input format to maintain; malformed bundles fail explicitly
  (exit 1), never silently degrade to a single incident.
- Recorded two-service lab bundles (positive + coincidence negative)
  are the evidence standard; synthetic negatives cover ordering,
  window, ambiguity, and unnamed-host cases.
- Metrics/database/AWS sources remain out of scope (Wave 7e).
