"""Wave 5b: performance measurement script smoke tests.

The full measurement is owner-run (lab/perf_measure.py --repeat 5) and
recorded dated in docs/PERFORMANCE.md. CI only proves the script runs
on a tiny subset, refuses a configured LLM endpoint, asserts diagnoses
against the baseline, and emits no hostname.
"""
from __future__ import annotations

import importlib.util
import json
import socket
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "lab" / "perf_measure.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("perf_measure", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


perf = _load_module()


def test_stats_median_p95_min_max():
    stats = perf.stats_ms([0.001, 0.002, 0.003, 0.100])
    assert stats["n"] == 4
    assert stats["median_ms"] == 2.5
    assert stats["p95_ms"] == 100.0
    assert stats["min_ms"] == 1.0
    assert stats["max_ms"] == 100.0


def test_synthetic_log_is_exactly_the_cap():
    text = perf._synthetic_log(64 * 1024)
    assert len(text.encode("utf-8")) == 64 * 1024
    assert text.endswith("\n")
    assert text == perf._synthetic_log(64 * 1024)


def test_refuses_configured_llm_endpoint():
    with pytest.raises(perf.PerfError, match="LLM endpoint configured"):
        perf.refuse_llm_env({"AUTORCA_LLM_API_KEY": "configured"})
    perf.refuse_llm_env({})
    perf.refuse_llm_env({"AUTORCA_LLM_API_KEY": "  "})


def test_smoke_run_asserts_diagnoses_and_hides_hostname(capsys, monkeypatch):
    for name in perf.LLM_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    exit_code = perf.main(
        ["--smoke", "--repeat", "1", "--repo", str(REPO_ROOT), "--json"]
    )
    assert exit_code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["smoke"] is True
    assert report["llm"].startswith("off")
    assert socket.gethostname() not in json.dumps(report)
    names = [section["name"] for section in report["sections"]]
    assert names == [
        "corpus_pipeline_per_incident",
        "corpus_pipeline_total",
        "large_log_pipeline",
        "git_diff_collect",
        "web_analyze_by_path",
        "web_analyze_by_upload",
        "history_append_at_cap",
        "history_list_at_cap",
        "evaluation_gate",
    ]
    gate = report["sections"][-1]
    assert gate["skipped"] is True
    git_section = report["sections"][3]
    assert git_section["name"] == "git_diff_collect"
    assert git_section["skipped"] is True
    for section in report["sections"]:
        if section.get("skipped"):
            continue
        assert section["median_ms"] >= 0
        assert section["p95_ms"] >= section["median_ms"]


def test_markdown_section_is_dated_and_number_free_until_run():
    report = {
        "measured_at_utc": "2026-12-30",
        "commit": "abc123",
        "python_version": "3.12.3",
        "cpu_count": 4,
        "repeat": 5,
        "smoke": False,
        "llm": "off",
        "network": "none",
        "sections": [
            {"name": "evaluation_gate", "skipped": True, "notes": "example"}
        ],
    }
    markdown = perf.render_markdown(report)
    assert "## Run 2026-12-30" in markdown
    assert "python lab/perf_measure.py --repeat 5" in markdown
