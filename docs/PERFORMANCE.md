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

## Run 2026-12-30 — commit `7d839044d049`

- Python 3.14.4, CPUs: 4, repeat: 5, smoke: False
- LLM: off (env refused if configured, web client stubbed); network: none
- Command: `python lab/perf_measure.py --repeat 5`

| Measurement | n | median ms | p95 ms | min ms | max ms | Notes |
|---|---:|---:|---:|---:|---:|---|
| corpus_pipeline_per_incident | 63 | 2.088 | 5.6 | 0.169 | 13.902 | 63 incidents, per-incident median of 5 runs; diagnoses asserted against baseline.json every run |
| corpus_pipeline_total | 5 | 179.927 | 229.288 | 163.957 | 229.288 | all 63 incidents per sample |
| large_log_pipeline | 5 | 8382.71 | 8411.597 | 8319.11 | 8411.597 | synthetic deterministic log, exactly 8388608 bytes (8192 KiB), docker_output source, abstains |
| git_diff_collect | 5 | 10.881 | 13.371 | 8.994 | 13.371 | GitCollector.collect_diff HEAD~1..HEAD on this repo, 25510 diff bytes, identical every repeat |
| web_analyze_by_path | 5 | 43.193 | 46.107 | 42.785 | 46.107 | INC-FT001-10 via analyze_incident paths, LLM stubbed off |
| web_analyze_by_upload | 5 | 42.87 | 47.26 | 42.074 | 47.26 | INC-FT001-10 via in-memory uploads, LLM stubbed off |
| history_append_at_cap | 5 | 3.504 | 3.789 | 2.695 | 3.789 | append with 200 records stored (atomic rewrite + prune), temp dir only |
| history_list_at_cap | 5 | 1.034 | 1.145 | 0.913 | 1.145 | list_records with 200 records stored, temp dir only |
| evaluation_gate | 3 | 272.834 | 284.845 | 270.302 | 284.845 | current_payload + baseline comparison, no diff asserted |

## Run 2026-12-30 — commit `5d64a32f0e67`

- Python 3.14.4, CPUs: 4, repeat: 5, smoke: False
- LLM: off (env refused if configured, web client stubbed); network: none
- Command: `python lab/perf_measure.py --repeat 5`

| Measurement | n | median ms | p95 ms | min ms | max ms | Notes |
|---|---:|---:|---:|---:|---:|---|
| corpus_pipeline_per_incident | 63 | 1.541 | 3.699 | 0.092 | 9.486 | 63 incidents, per-incident median of 5 runs; diagnoses asserted against baseline.json every run |
| corpus_pipeline_total | 5 | 116.844 | 124.24 | 111.88 | 124.24 | all 63 incidents per sample |
| large_log_pipeline | 5 | 395.301 | 396.576 | 381.086 | 396.576 | synthetic deterministic log, exactly 8388608 bytes (8192 KiB), docker_output source, abstains |
| git_diff_collect | 5 | 6.951 | 8.226 | 6.881 | 8.226 | GitCollector.collect_diff HEAD~1..HEAD on this repo, 6462 diff bytes, identical every repeat |
| web_analyze_by_path | 5 | 45.227 | 48.259 | 33.771 | 48.259 | INC-FT001-10 via analyze_incident paths, LLM stubbed off |
| web_analyze_by_upload | 5 | 34.423 | 38.738 | 32.164 | 38.738 | INC-FT001-10 via in-memory uploads, LLM stubbed off |
| history_append_at_cap | 5 | 3.656 | 4.65 | 3.535 | 4.65 | append with 200 records stored (atomic rewrite + prune), temp dir only |
| history_list_at_cap | 5 | 1.073 | 1.319 | 0.915 | 1.319 | list_records with 200 records stored, temp dir only |
| evaluation_gate | 3 | 217.63 | 227.159 | 209.744 | 227.159 | current_payload + baseline comparison, no diff asserted |
