#!/usr/bin/env python3
"""Wave 5b: documented, reproducible performance measurements.

Owner-run only:  python lab/perf_measure.py --repeat 5 [--json|--markdown]

Contract:
- LLM off and no network: refuses to run when an LLM endpoint is
  configured in the environment, and stubs the web LLM client with a
  failing one so a diagnosed incident can never reach a provider.
- Deterministic inputs: the labeled corpus (sorted), a synthetic log
  generated from a fixed pattern at exactly the 8 MiB source cap, this
  repo's HEAD~1..HEAD diff, one recorded incident through the web
  analyze path (by path and by upload), and history at its 200 cap.
- Diagnoses are asserted unchanged against evaluation/baseline.json on
  every corpus run, and the gate comparison must show no diff. A perf
  run that changes behavior fails loudly instead of printing numbers.
- Writes only to a temporary directory (history store). Nothing in the
  repo or corpus is written.
- Output carries Python version, CPU count, commit, date, and repeat
  count. It never prints a hostname or machine name.
- Numbers exist only when the owner runs this. docs/PERFORMANCE.md
  records dated output; this script invents nothing.

Access boundary: this file is allowlisted explicitly in
tests/test_access_boundary.py (Wave 5b) for exactly this job.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

LLM_ENV_VARS = ("AUTORCA_LLM_API_KEY", "AUTORCA_LLM_MODEL", "AUTORCA_LLM_BASE_URL")
LOG_CAP_BYTES = 8 * 1024 * 1024
RECORDED_INCIDENT = "INC-FT001-10"
EXPECTED_WEB_ROOT_CAUSE = "missing_environment_variable"


class PerfError(RuntimeError):
    pass


def stats_ms(samples_seconds: Sequence[float]) -> Dict[str, float]:
    """Median/p95/min/max in milliseconds. p95 is nearest-rank."""
    if not samples_seconds:
        raise PerfError("no samples to summarize")
    ordered = sorted(samples_seconds)
    rank = max(1, math.ceil(0.95 * len(ordered)))
    return {
        "n": len(ordered),
        "median_ms": round(statistics.median(ordered) * 1000, 3),
        "p95_ms": round(ordered[rank - 1] * 1000, 3),
        "min_ms": round(ordered[0] * 1000, 3),
        "max_ms": round(ordered[-1] * 1000, 3),
    }


def _timed(fn: Callable[[], object]) -> float:
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


def refuse_llm_env(env: Optional[Dict[str, str]] = None) -> None:
    source = os.environ if env is None else env
    configured = [name for name in LLM_ENV_VARS if (source.get(name) or "").strip()]
    if configured:
        raise PerfError(
            "refusing to measure with an LLM endpoint configured ("
            + ", ".join(configured)
            + " set). Unset it and re-run; measurements are LLM-off."
        )


def _commit_id(repo: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    commit = out.stdout.strip()
    return commit if out.returncode == 0 and commit else "unknown"


def _synthetic_log(size_bytes: int) -> str:
    lines = []
    total = 0
    seq = 0
    while total < size_bytes:
        line = (
            f"2026-01-01T00:00:00Z INFO worker heartbeat "
            f"seq={seq:08d} status=ok\n"
        )
        lines.append(line)
        total += len(line)
        seq += 1
    text = "".join(lines)[:size_bytes]
    if not text.endswith("\n"):
        text = text[:-1] + "\n"
    assert len(text.encode("utf-8")) == size_bytes
    return text


def measure_corpus(repeat: int, limit: Optional[int]) -> Dict[str, object]:
    from evaluation.corpus import load_corpus
    from evaluation.gate import load_baseline
    from evaluation.harness import build_pipeline, load_taxonomy_entries
    from pipeline import PipelineInput

    taxonomy = load_taxonomy_entries()
    incidents = load_corpus(taxonomy_index=taxonomy)
    if limit is not None:
        incidents = incidents[:limit]
    baseline = {
        record["incident_id"]: record
        for record in load_baseline()["incidents"]
    }
    pipeline = build_pipeline()

    def run_one(incident) -> None:
        sources = {name: incident.sources[name] for name in sorted(incident.sources)}
        result = pipeline.run(
            PipelineInput(analysis_id=incident.incident_id, sources=sources)
        )
        selected = result.selected
        actual_label = selected.label if selected else None
        actual_type = selected.failure_type_id if selected else None
        expected = baseline.get(incident.incident_id)
        if expected is None:
            raise PerfError(f"{incident.incident_id}: not in baseline.json")
        if (
            actual_label != expected["actual_root_cause_label"]
            or actual_type != expected["actual_failure_type_id"]
        ):
            raise PerfError(
                f"{incident.incident_id}: diagnosis changed during measurement "
                f"({actual_type}/{actual_label} != baseline "
                f"{expected['actual_failure_type_id']}/"
                f"{expected['actual_root_cause_label']}). "
                "A perf run must never silently become a behavior change."
            )

    for incident in incidents:
        run_one(incident)
    per_incident_median: List[float] = []
    total_samples: List[float] = []
    for incident in incidents:
        samples = [_timed(lambda: run_one(incident)) for _ in range(repeat)]
        per_incident_median.append(statistics.median(samples))
    for _ in range(repeat):
        total_samples.append(
            _timed(lambda: [run_one(incident) for incident in incidents])
        )
    return {
        "name": "corpus_pipeline_per_incident",
        **stats_ms(per_incident_median),
        "notes": (
            f"{len(incidents)} incidents, per-incident median of {repeat} runs; "
            "diagnoses asserted against baseline.json every run"
        ),
        "corpus_total": {
            "name": "corpus_pipeline_total",
            **stats_ms(total_samples),
            "notes": f"all {len(incidents)} incidents per sample",
        },
    }


def measure_large_log(repeat: int, size_bytes: int) -> Dict[str, object]:
    from evaluation.harness import build_pipeline
    from pipeline import PipelineInput

    pipeline = build_pipeline()
    log_text = _synthetic_log(size_bytes)

    def run() -> None:
        result = pipeline.run(
            PipelineInput(analysis_id="perf-large-log",
                          sources={"docker_output": log_text})
        )
        if result.selected is not None:
            raise PerfError(
                "synthetic benign log produced a diagnosis: "
                f"{result.selected.label}"
            )

    run()
    samples = [_timed(run) for _ in range(repeat)]
    return {
        "name": "large_log_pipeline",
        **stats_ms(samples),
        "notes": (
            f"synthetic deterministic log, exactly {size_bytes} bytes "
            f"({size_bytes // 1024} KiB), docker_output source, abstains"
        ),
    }


def measure_git_diff(repeat: int, repo: Path) -> Dict[str, object]:
    from access import AccessPolicy
    from collectors.git_collector import GitCollector

    with AccessPolicy.from_roots([str(repo)], max_bytes=LOG_CAP_BYTES) as policy:
        repo_dir = policy.open_dir(str(repo))
        try:
            collector = GitCollector(repo_dir)
            first = collector.collect_diff()
            if not first.strip():
                raise PerfError("git diff HEAD~1..HEAD is empty; nothing to measure")

            def run() -> None:
                diff = collector.collect_diff()
                if diff != first:
                    raise PerfError("git diff changed between repeats")

            samples = [_timed(run) for _ in range(repeat)]
        finally:
            os.close(repo_dir.fd)
    return {
        "name": "git_diff_collect",
        **stats_ms(samples),
        "notes": (
            f"GitCollector.collect_diff HEAD~1..HEAD on this repo, "
            f"{len(first.encode('utf-8'))} diff bytes, identical every repeat"
        ),
    }


def measure_web(repeat: int) -> List[Dict[str, object]]:
    import web_app
    from web_app import WebSettings, analyze_incident

    class _FailingClient:
        def __init__(self, **kwargs) -> None:
            pass

        def generate(self, request):
            raise web_app.LLMClientError("provider disabled during measurement")

    original = web_app.OpenAICompatibleLLMClient
    web_app.OpenAICompatibleLLMClient = _FailingClient
    try:
        incident_dir = (
            REPO_ROOT / "evaluation" / "corpus" / "incidents" / RECORDED_INCIDENT
        )
        settings = WebSettings(
            host="127.0.0.1",
            token="perf-measurement-token-not-used",
            allowed_roots=(REPO_ROOT,),
        )
        path_payload = {
            "environment": "local",
            "k8s_pod": str(incident_dir / "pod.json"),
            "docker_log": str(incident_dir / "previous.log"),
        }
        uploads = {
            "k8s_pod": (incident_dir / "pod.json").read_text(encoding="utf-8"),
            "docker_log": (incident_dir / "previous.log").read_text(
                encoding="utf-8"
            ),
        }

        def check(result: dict) -> None:
            deterministic = result["deterministic"]
            if deterministic["root_cause"] != EXPECTED_WEB_ROOT_CAUSE:
                raise PerfError(
                    f"web analyze root cause changed: {deterministic['root_cause']}"
                )
            if result.get("final_rca") is not None:
                raise PerfError("LLM produced output during measurement")

        def run_path() -> None:
            check(analyze_incident(dict(path_payload), settings))

        def run_upload() -> None:
            check(analyze_incident(
                {"environment": "local"}, settings, uploads=dict(uploads)
            ))

        run_path()
        run_upload()
        return [
            {
                "name": "web_analyze_by_path",
                **stats_ms([_timed(run_path) for _ in range(repeat)]),
                "notes": f"{RECORDED_INCIDENT} via analyze_incident paths, LLM stubbed off",
            },
            {
                "name": "web_analyze_by_upload",
                **stats_ms([_timed(run_upload) for _ in range(repeat)]),
                "notes": f"{RECORDED_INCIDENT} via in-memory uploads, LLM stubbed off",
            },
        ]
    finally:
        web_app.OpenAICompatibleLLMClient = original


def measure_history(repeat: int, cap: int) -> List[Dict[str, object]]:
    from web.history import MAX_HISTORY_RECORDS, HistoryStore

    if cap > MAX_HISTORY_RECORDS:
        raise PerfError(f"history cap {cap} exceeds store cap {MAX_HISTORY_RECORDS}")
    with tempfile.TemporaryDirectory(prefix="autorca-perf-history-") as tmp:
        store = HistoryStore(Path(tmp) / "history")
        for index in range(cap):
            store.append({
                "id": f"perf-record-{index:04d}",
                "status": "abstained",
                "root_cause": None,
                "sources": ["docker_log"],
            })
        counter = [cap]

        def run_append() -> None:
            counter[0] += 1
            store.append({
                "id": f"perf-record-{counter[0]:04d}",
                "status": "abstained",
                "root_cause": None,
                "sources": ["docker_log"],
            })

        def run_list() -> None:
            records = store.list_records()
            expected = min(counter[0], MAX_HISTORY_RECORDS)
            if len(records) != expected:
                raise PerfError(
                    f"history holds {len(records)} records, expected {expected}"
                )

        run_list()
        append_samples = [_timed(run_append) for _ in range(repeat)]
        list_samples = [_timed(run_list) for _ in range(repeat)]
    return [
        {
            "name": "history_append_at_cap",
            **stats_ms(append_samples),
            "notes": f"append with {cap} records stored (atomic rewrite + prune), temp dir only",
        },
        {
            "name": "history_list_at_cap",
            **stats_ms(list_samples),
            "notes": f"list_records with {cap} records stored, temp dir only",
        },
    ]


def measure_gate(repeat: int) -> Dict[str, object]:
    from evaluation.gate import compare_to_baseline, current_payload, load_baseline

    baseline = load_baseline()

    def run() -> None:
        problems = compare_to_baseline(baseline, current_payload())
        if problems:
            raise PerfError(
                "gate diff during measurement: " + "; ".join(problems[:5])
            )

    run()
    samples = [_timed(run) for _ in range(repeat)]
    return {
        "name": "evaluation_gate",
        **stats_ms(samples),
        "notes": "current_payload + baseline comparison, no diff asserted",
    }


def run_measurements(
    repeat: int, repo: Path, smoke: bool
) -> Dict[str, object]:
    refuse_llm_env()
    corpus = measure_corpus(repeat, limit=3 if smoke else None)
    sections: List[Dict[str, object]] = [corpus, corpus.pop("corpus_total")]
    sections.append(
        measure_large_log(repeat, 64 * 1024 if smoke else LOG_CAP_BYTES)
    )
    if smoke:
        sections.append({
            "name": "git_diff_collect",
            "skipped": True,
            "notes": "skipped in --smoke (shallow CI checkout); full run measures it",
        })
    else:
        sections.append(measure_git_diff(repeat, repo))
    sections.extend(measure_web(repeat))
    sections.extend(measure_history(repeat, cap=20 if smoke else 200))
    if smoke:
        sections.append({
            "name": "evaluation_gate",
            "skipped": True,
            "notes": "skipped in --smoke; full run measures it",
        })
    else:
        sections.append(measure_gate(max(1, min(repeat, 3))))
    return {
        "schema_version": 1,
        "measured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "commit": _commit_id(repo),
        "python_version": ".".join(str(part) for part in sys.version_info[:3]),
        "cpu_count": os.cpu_count(),
        "repeat": repeat,
        "smoke": smoke,
        "llm": "off (env refused if configured, web client stubbed)",
        "network": "none",
        "sections": sections,
    }


def render_markdown(report: Dict[str, object]) -> str:
    lines = [
        f"## Run {report['measured_at_utc']} — commit `{str(report['commit'])[:12]}`",
        "",
        f"- Python {report['python_version']}, CPUs: {report['cpu_count']}, "
        f"repeat: {report['repeat']}, smoke: {report['smoke']}",
        f"- LLM: {report['llm']}; network: {report['network']}",
        "- Command: `python lab/perf_measure.py --repeat "
        f"{report['repeat']}`",
        "",
        "| Measurement | n | median ms | p95 ms | min ms | max ms | Notes |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for section in report["sections"]:
        if section.get("skipped"):
            lines.append(
                f"| {section['name']} | - | - | - | - | - | {section['notes']} |"
            )
        else:
            lines.append(
                f"| {section['name']} | {section['n']} | {section['median_ms']} "
                f"| {section['p95_ms']} | {section['min_ms']} "
                f"| {section['max_ms']} | {section['notes']} |"
            )
    lines.append("")
    return "\n".join(lines)


def render_text(report: Dict[str, object]) -> str:
    lines = [
        f"AutoRCA performance measurements {report['measured_at_utc']} "
        f"commit={str(report['commit'])[:12]} "
        f"python={report['python_version']} cpus={report['cpu_count']} "
        f"repeat={report['repeat']} smoke={report['smoke']}",
        f"llm: {report['llm']}; network: {report['network']}",
    ]
    for section in report["sections"]:
        if section.get("skipped"):
            lines.append(f"{section['name']}: skipped ({section['notes']})")
        else:
            lines.append(
                f"{section['name']}: n={section['n']} "
                f"median={section['median_ms']}ms p95={section['p95_ms']}ms "
                f"min={section['min_ms']}ms max={section['max_ms']}ms "
                f"({section['notes']})"
            )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument("--smoke", action="store_true",
                        help="tiny subset for CI/tests; numbers are not recordable")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--markdown", action="store_true",
                        help="emit a dated docs/PERFORMANCE.md section")
    args = parser.parse_args(argv)
    if not 1 <= args.repeat <= 50:
        parser.error("--repeat must be between 1 and 50")
    try:
        report = run_measurements(args.repeat, args.repo.resolve(), args.smoke)
    except PerfError as exc:
        print(f"PERF_MEASURE_FAILED: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif args.markdown:
        print(render_markdown(report))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
