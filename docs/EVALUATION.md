# Evaluation

## Corpus

74 incidents under evaluation/corpus/: real recordings from the
kind labs and GitHub Actions, plus hand-shaped fixtures that are
labeled as such in their rationale. Decoys (evidence that looks
like a failure but is handled/passing) and abstain cases are
first-class citizens, not filler.

## Baseline and gate

evaluation/baseline.json is the measured behavior of the engine on
the corpus. The gate (`python -m evaluation.gate`) fails on any
diff. A baseline transition is its own approved commit: archive the
old baseline, regenerate, record old/new sha256 in
EVALUATION_BASELINE.md. Corpus fixture flips are also separate
approved commits. This keeps every behavior change attributable.

## Labs

- Language lab: 15 scenarios (Node/Java/Go/Python) in kind.
- Hard lab: 8 scenarios including correct abstentions.
- Both must finish with 0 WRONG; a missed diagnosis from missing
  log collection is reported honestly and rerun, never hidden.

## What the numbers mean

Correct diagnoses, incorrect abstentions, and false diagnoses are
reported separately. Confidence is a rule weight, not accuracy.
Performance numbers are dated runs on one machine in
PERFORMANCE.md, not universal claims.

## Not yet measured

Independent test on 10-20 real production failures (needs sanitized
real incidents), GitLab/Jenkins on real runners, AWS/metrics/db
sources. Until measured, they are not claimed.
