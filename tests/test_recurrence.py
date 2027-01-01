"""Recurrence tracking in the metrics report.

A failure type is "recurring" only when diagnosed at least twice in
the window. Trend compares the two halves of the window (or of the
observed diagnosis span when no window is given), deterministically.
Only whitelisted fields (failure type, counts, timestamps, generic
fix steps) may appear; raw evidence and secrets never do.
"""
import json
from datetime import datetime, timedelta, timezone

from reporting.metrics import (
    MetricsStore, aggregate, build_record, recurrence, render_report,
)

NOW = datetime(2027, 1, 31, tzinfo=timezone.utc)


def _rec(ft="FT001", days_ago=0, outcome="diagnosed"):
    return build_record(
        outcome=outcome, duration_ms=100,
        failure_type_id=ft if outcome == "diagnosed" else None,
        source_kinds=["ci_log"], environment="production",
        timestamp=NOW - timedelta(days=days_ago))


def test_recurring_detected_with_frequency_and_span():
    records = [_rec(days_ago=20), _rec(days_ago=10), _rec(days_ago=1),
               _rec(ft="FT011", days_ago=2),
               _rec(outcome="abstained", days_ago=1)]
    items = recurrence(records, now=NOW)
    assert [i["failure_type_id"] for i in items] == ["FT001"]
    item = items[0]
    assert item["count"] == 3
    assert item["first_seen"] == (NOW - timedelta(days=20)).isoformat()
    assert item["last_seen"] == (NOW - timedelta(days=1)).isoformat()
    assert item["share_of_diagnosed"] == round(3 / 4, 4)
    assert item["fix_steps"], "generic fix steps linked for the FT"
    assert all(isinstance(s, str) and s for s in item["fix_steps"])


def test_empty_and_single_make_no_recurrence_claim():
    assert recurrence([], now=NOW) == []
    assert recurrence([_rec()], now=NOW) == []
    assert recurrence([_rec(), _rec(ft="FT002")], now=NOW) == []
    report = aggregate([_rec()], now=NOW)
    assert report["recurring_failure_types"] == []
    assert "none detected" in render_report(report)
    empty = aggregate([], now=NOW)
    assert empty["recurring_failure_types"] == []
    assert "Recurring" not in render_report(empty) or \
        "none detected" in render_report(empty)


def test_trend_increasing_stable_decreasing():
    # 30-day window: midpoint is 15 days ago.
    increasing = [_rec(days_ago=25)] + [_rec(days_ago=d)
                                        for d in (10, 5, 1)]
    decreasing = [_rec(days_ago=d) for d in (28, 25, 20)] + \
        [_rec(days_ago=2)]
    stable = [_rec(days_ago=25), _rec(days_ago=24),
              _rec(days_ago=5), _rec(days_ago=1)]
    for records, expected in ((increasing, "increasing"),
                              (decreasing, "decreasing"),
                              (stable, "stable")):
        item = recurrence(records, days=30, now=NOW)[0]
        assert item["trend"] == expected, item
        assert item["first_half_count"] + item["second_half_count"] == \
            item["count"]


def test_trend_same_timestamp_is_stable_not_decreasing():
    item = recurrence([_rec(days_ago=3), _rec(days_ago=3)], now=NOW)[0]
    assert item["trend"] == "stable"
    assert item["frequency_per_week"] is None  # no span: no rate claim


def test_window_days_excludes_old_occurrences():
    records = [_rec(days_ago=40), _rec(days_ago=39), _rec(days_ago=1)]
    assert recurrence(records, days=30, now=NOW) == []
    item = recurrence(records, days=60, now=NOW)[0]
    assert item["count"] == 3
    report = aggregate(records, days=30, now=NOW)
    assert report["recurring_failure_types"] == []


def test_corrupt_lines_and_records_are_skipped(tmp_path):
    directory = tmp_path / "metrics"
    store = MetricsStore(directory)
    store.append(_rec(days_ago=2))
    store.append(_rec(days_ago=1))
    with open(directory / "metrics.jsonl", "a") as handle:
        handle.write("not json\n{\"outcome\": \"diagnosed\"}\n")
    items = recurrence(store.list_records(), now=NOW)
    assert len(items) == 1 and items[0]["count"] == 2
    # Corrupt dicts passed directly are skipped, never fatal.
    junk = [None, "x", {}, {"outcome": "diagnosed", "ts": "junk",
                             "failure_type_id": "FT001"},
            {"outcome": "diagnosed", "ts": NOW.isoformat(),
             "failure_type_id": "not-an-ft"}]
    assert recurrence(junk, now=NOW) == []


def test_no_leakage_of_extra_fields_or_secrets():
    records = []
    for days_ago in (5, 1):
        record = _rec(days_ago=days_ago)
        record["evidence"] = "SECRET-VALUE /private/path token=abc"
        record["repo"] = "private-repo-name"
        records.append(record)
    report = aggregate(records, now=NOW)
    for fmt in ("text", "json", "markdown"):
        rendered = render_report(report, fmt)
        assert "SECRET-VALUE" not in rendered
        assert "/private/path" not in rendered
        assert "private-repo-name" not in rendered
        assert "FT001" in rendered


def test_unknown_failure_type_gets_no_invented_steps():
    item = recurrence([_rec(ft="FT999", days_ago=5),
                       _rec(ft="FT999", days_ago=1)], now=NOW)[0]
    assert item["fix_steps"] == []


def test_report_formats_carry_recurrence_section():
    records = [_rec(days_ago=20), _rec(days_ago=2), _rec(days_ago=1)]
    report = aggregate(records, days=30, now=NOW)
    text = render_report(report)
    assert "Recurring failure types" in text and "FT001" in text
    assert "increasing" in text
    markdown = render_report(report, "markdown")
    assert "### Recurring failure types" in markdown
    parsed = json.loads(render_report(report, "json"))
    assert parsed["recurring_failure_types"][0]["count"] == 3
    assert parsed["recurring_failure_types"][0]["trend"] == "increasing"
