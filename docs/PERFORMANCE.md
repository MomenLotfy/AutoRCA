# Performance measurements

Dated, reproducible measurements only. No number belongs here without
the command that produced it, the commit, and the date. Optimization
(Wave 5c) is allowed only against a hotspot measured here.

## How to measure

Run on the owner's machine, LLM endpoint unset (the script refuses to
run otherwise and stubs the web LLM client; no network is used):

    source ~/.venvs/autorca/bin/activate
    export GIT_CONFIG_NOSYSTEM=1
    python lab/perf_measure.py --repeat 5
    python lab/perf_measure.py --repeat 5 --markdown

Append the --markdown output below as a new dated section. Do not
edit old runs; a new run is a new section, so regressions and
improvements stay visible. Smoke output (--smoke) is for CI only and
must never be recorded here.

## What is measured

- corpus_pipeline_per_incident / corpus_pipeline_total — the
  deterministic pipeline over all 63 corpus incidents; every run
  asserts each diagnosis still matches evaluation/baseline.json.
- large_log_pipeline — a synthetic deterministic log at exactly the
  8 MiB source cap through the pipeline (docker_output); it must
  abstain.
- git_diff_collect — GitCollector.collect_diff for
  HEAD~1..HEAD on this repo; identical bytes every repeat.
- web_analyze_by_path / web_analyze_by_upload — one recorded
  incident (INC-FT001-10) through analyze_incident, LLM stubbed off;
  the root cause is asserted.
- history_append_at_cap / history_list_at_cap — history store at
  the 200-record cap, in a temporary directory only.
- evaluation_gate — gate payload + baseline comparison; no diff is
  asserted.

Each section reports n, median, p95 (nearest-rank), min, and max in
milliseconds, plus Python version, CPU count, commit, and date. The
script never prints a hostname or machine name, and writes only to a
temporary directory.

## Runs

_No measurements recorded yet. The first dated run is appended by the
owner after Wave 5b lands; until then this file claims no numbers._
