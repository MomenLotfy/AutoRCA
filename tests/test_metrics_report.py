"""Diagnosis metrics: opt-in recording and aggregate report."""
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from reporting.metrics import (
    MetricsError, MetricsStore, aggregate, build_record, record_analysis,
    render_report,
)


def _record(outcome="diagnosed", ft="FT001", ms=100, days_ago=0):
    return build_record(
        outcome=outcome, duration_ms=ms, failure_type_id=ft,
        source_kinds=["ci_log"], environment="production",
        timestamp=datetime.now(timezone.utc) - timedelta(days=days_ago))


def test_off_by_default(tmp_path):
    assert record_analysis(
        outcome="diagnosed", duration_ms=1, failure_type_id="FT001",
        source_kinds=[], environment="local", env={}) is False
    assert list(tmp_path.iterdir()) == []


def test_recording_modes_and_whitelist(tmp_path):
    directory = tmp_path / "metrics"
    assert record_analysis(
        outcome="diagnosed", duration_ms=42, failure_type_id="FT011",
        source_kinds=["k8s_pod", "/secret/path", "token=abc"],
        environment="staging",
        env={"AUTORCA_METRICS_DIR": str(directory)}) is True
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    path = directory / "metrics.jsonl"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_text()
    assert "secret" not in raw and "token" not in raw
    record = json.loads(raw)
    assert record["source_kinds"] == ["k8s_pod"]
    assert set(record) == {"ts", "duration_ms", "outcome",
                           "failure_type_id", "source_kinds", "environment"}


def test_relative_dir_refused():
    with pytest.raises(MetricsError):
        record_analysis(outcome="diagnosed", duration_ms=1,
                        failure_type_id=None, source_kinds=[],
                        environment="local",
                        env={"AUTORCA_METRICS_DIR": "relative/path"})


def test_aggregation_and_window():
    records = [_record(ms=100), _record(ft="FT011", ms=300),
               _record(outcome="abstained", ft=None, ms=200),
               _record(outcome="failed", ft=None, ms=50, days_ago=40)]
    report = aggregate(records, days=30)
    assert report["total_analyses"] == 3
    assert report["diagnosed"] == 2 and report["abstained"] == 1
    assert report["diagnosis_rate"] == round(2 / 3, 4)
    assert report["median_duration_ms"] == 200
    assert {t["failure_type_id"] for t in report["top_failure_types"]} == {
        "FT001", "FT011"}
    assert "estimated_time_saved" not in report


def test_estimate_only_with_baseline_and_labeled():
    records = [_record(), _record()]
    report = aggregate(records, baseline_minutes=30)
    estimate = report["estimated_time_saved"]
    assert estimate["estimate"] is True
    assert estimate["estimated_minutes_saved"] == 60
    text = render_report(report)
    assert "Estimated time saved: 60" in text and "not measured" in text
    assert "Estimated" not in render_report(aggregate(records))


def test_empty_and_corrupt_lines(tmp_path):
    directory = tmp_path / "metrics"
    store = MetricsStore(directory)
    assert store.list_records() == []
    assert "No analyses recorded" in render_report(aggregate([]))
    store.append(_record())
    with open(directory / "metrics.jsonl", "a") as handle:
        handle.write("not json\n{\"outcome\": \"diagnosed\"}\n")
    assert len(store.list_records()) == 1


def test_wide_permissions_refused(tmp_path):
    directory = tmp_path / "metrics"
    MetricsStore(directory).append(_record())
    os.chmod(directory, 0o755)
    with pytest.raises(MetricsError):
        MetricsStore(directory).list_records()


def test_markdown_and_json_render():
    report = aggregate([_record()], days=7, baseline_minutes=15)
    assert render_report(report, "markdown").startswith("## ")
    parsed = json.loads(render_report(report, "json"))
    assert parsed["window_days"] == 7
    assert parsed["estimated_time_saved"]["estimate"] is True
