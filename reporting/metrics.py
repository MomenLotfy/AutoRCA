"""Opt-in local diagnosis metrics and aggregate report.

Off unless AUTORCA_METRICS_DIR names an absolute directory. One JSONL
record per analysis (CLI, web, ci/k8s collect via the CLI; a bundle
records one aggregate): timestamp, duration, outcome, failure type id,
source kinds, environment. Never raw evidence, paths, repo names,
secrets, or LLM output; every field is whitelisted and validated here,
so a caller cannot smuggle content into the store.

Directory 0700, file 0600, O_NOFOLLOW, foreign owner or wider
permissions refused (same discipline as web/history.py). Corrupt lines
are skipped on read, never fatal. Retention: last MAX_RECORDS.

Estimated time saved appears only when the owner configures a baseline
(--baseline-minutes or AUTORCA_METRICS_BASELINE_MINUTES) and is always
labeled an estimate; without a baseline no savings number is produced.

Recurrence tracking: the report also lists failure types diagnosed
at least twice in the window, with count, share, first/last seen,
a deterministic trend (first vs second half of the window) and
generic fix steps. Computed from the same whitelisted records;
web history is deliberately not merged in (separate opt-in store,
would double-count web analyses). No recurrence is claimed from
zero or one occurrence.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import statistics
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from reporting.fix_suggestion import generic_fix_steps

METRICS_FILENAME = "metrics.jsonl"
MAX_RECORDS = 10000
MAX_FILE_BYTES = 16 * 1024 * 1024
OUTCOMES = ("diagnosed", "abstained", "failed")
ENVIRONMENTS = ("local", "staging", "production")
SOURCE_KINDS = frozenset({
    "traceback", "ci_log", "docker_output", "docker_events",
    "kernel_log", "k8s_pod", "k8s_events", "test_output", "git_diff",
    "bundle",
})
_FT_RE = re.compile(r"^FT\d{3}$")
_LOCK = threading.Lock()


class MetricsError(OSError):
    """Metrics could not be read or written. Messages carry no paths."""


def metrics_dir_from_env(env=None):
    env = os.environ if env is None else env
    raw = (env.get("AUTORCA_METRICS_DIR") or "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        raise MetricsError("AUTORCA_METRICS_DIR must be an absolute path")
    return path


def baseline_minutes_from_env(env=None):
    env = os.environ if env is None else env
    raw = (env.get("AUTORCA_METRICS_BASELINE_MINUTES") or "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        raise MetricsError(
            "AUTORCA_METRICS_BASELINE_MINUTES must be a number") from None
    if value <= 0:
        raise MetricsError("AUTORCA_METRICS_BASELINE_MINUTES must be positive")
    return value


def build_record(*, outcome, duration_ms, failure_type_id,
                 source_kinds, environment, timestamp=None):
    if outcome not in OUTCOMES:
        raise MetricsError("invalid metrics outcome")
    if environment not in ENVIRONMENTS:
        raise MetricsError("invalid metrics environment")
    if failure_type_id is not None and not _FT_RE.match(str(failure_type_id)):
        raise MetricsError("invalid metrics failure type")
    kinds = sorted({k for k in source_kinds if k in SOURCE_KINDS})
    ts = timestamp or datetime.now(timezone.utc)
    return {
        "ts": ts.astimezone(timezone.utc).isoformat(),
        "duration_ms": max(0, int(duration_ms)),
        "outcome": outcome,
        "failure_type_id": failure_type_id,
        "source_kinds": kinds,
        "environment": environment,
    }


def outcome_for_status(status):
    if status == "diagnosed":
        return "diagnosed"
    if status == "abstained":
        return "abstained"
    return "failed"


def _valid_record(record):
    try:
        if not isinstance(record, dict):
            return False
        datetime.fromisoformat(record["ts"])
        return (
            record["outcome"] in OUTCOMES
            and record["environment"] in ENVIRONMENTS
            and isinstance(record["duration_ms"], int)
            and record["duration_ms"] >= 0
            and (record["failure_type_id"] is None
                 or bool(_FT_RE.match(str(record["failure_type_id"]))))
            and isinstance(record["source_kinds"], list)
            and all(k in SOURCE_KINDS for k in record["source_kinds"])
        )
    except (KeyError, TypeError, ValueError):
        return False


class MetricsStore:
    def __init__(self, directory):
        self.directory = Path(directory)

    def append(self, record):
        if not _valid_record(record):
            raise MetricsError("invalid metrics record")
        line = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        with _LOCK:
            dir_fd = self._open_directory(create=True)
            try:
                records = self._read(dir_fd)
                records.append(record)
                self._write(dir_fd, records[-MAX_RECORDS:])
            finally:
                os.close(dir_fd)

    def list_records(self):
        with _LOCK:
            try:
                dir_fd = self._open_directory(create=False)
            except FileNotFoundError:
                return []
            try:
                return self._read(dir_fd)
            finally:
                os.close(dir_fd)

    def _open_directory(self, create):
        if create:
            try:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError:
                raise MetricsError(
                    "metrics directory could not be created") from None
        flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
        try:
            dir_fd = os.open(str(self.directory), flags)
        except FileNotFoundError:
            raise
        except OSError:
            raise MetricsError(
                "metrics directory could not be opened safely") from None
        try:
            info = os.fstat(dir_fd)
            if not stat.S_ISDIR(info.st_mode):
                raise MetricsError("metrics path is not a directory")
            if info.st_uid != os.geteuid():
                raise MetricsError(
                    "metrics directory must be owned by the current user")
            if info.st_mode & 0o077:
                raise MetricsError(
                    "metrics directory must not be accessible by group "
                    "or others (chmod 700)")
        except BaseException:
            os.close(dir_fd)
            raise
        return dir_fd

    def _read(self, dir_fd):
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open(METRICS_FILENAME, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return []
        except OSError:
            raise MetricsError(
                "metrics file could not be opened safely") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise MetricsError("metrics file is not a regular owned file")
            if info.st_mode & 0o077:
                raise MetricsError(
                    "metrics file must not be accessible by group or "
                    "others (chmod 600)")
            if info.st_size > MAX_FILE_BYTES:
                raise MetricsError("metrics file is too large")
            raw = b""
            while len(raw) <= MAX_FILE_BYTES:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        records = []
        for line in raw.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue  # corrupt line: skipped, never fatal
            if _valid_record(record):
                records.append(record)
        return records[-MAX_RECORDS:]

    def _write(self, dir_fd, records):
        payload = "".join(
            json.dumps(r, separators=(",", ":")) + "\n" for r in records
        ).encode()
        tmp = f".{METRICS_FILENAME}.tmp-{secrets.token_hex(8)}"
        flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open(tmp, flags, 0o600, dir_fd=dir_fd)
        except OSError:
            raise MetricsError("metrics file could not be written") from None
        try:
            view = memoryview(payload)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        except OSError:
            os.close(fd)
            self._unlink(dir_fd, tmp)
            raise MetricsError("metrics file could not be written") from None
        os.close(fd)
        try:
            os.replace(tmp, METRICS_FILENAME,
                       src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
        except OSError:
            self._unlink(dir_fd, tmp)
            raise MetricsError("metrics file could not be written") from None

    @staticmethod
    def _unlink(dir_fd, name):
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass


def record_analysis(*, outcome, duration_ms, failure_type_id,
                    source_kinds, environment, env=None):
    """Record one analysis if metrics are enabled. Returns True if stored.

    A metrics failure never masks the diagnosis: callers warn on
    MetricsError and keep the analysis exit code.
    """
    directory = metrics_dir_from_env(env)
    if directory is None:
        return False
    MetricsStore(directory).append(build_record(
        outcome=outcome, duration_ms=duration_ms,
        failure_type_id=failure_type_id, source_kinds=source_kinds,
        environment=environment))
    return True


RECURRENCE_MIN_COUNT = 2


def _record_timestamp(record):
    try:
        ts = datetime.fromisoformat(record["ts"])
    except (KeyError, TypeError, ValueError):
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def recurrence(records, *, days=None, now=None):
    """Failure types diagnosed at least twice in the window.

    Deterministic: trend compares occurrence counts in the first and
    second half of the window (--days) or of the observed diagnosis
    span (no window). Only whitelisted fields are emitted: failure
    type, count, share of diagnoses, first/last seen, trend, halves,
    frequency per week (only when the span is at least a day), and
    generic fix steps for that failure type. Extra record fields are
    ignored, so raw evidence or secrets cannot leak through here.
    Empty or single-occurrence input yields no recurrence claim.
    """
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    cutoff = now - timedelta(days=days) if days is not None else None
    diagnosed_total = 0
    by_type = {}
    for record in records or []:
        if not isinstance(record, dict) \
                or record.get("outcome") != "diagnosed":
            continue
        ts = _record_timestamp(record)
        if ts is None or (cutoff is not None and ts < cutoff):
            continue
        diagnosed_total += 1
        ft = record.get("failure_type_id")
        if ft and _FT_RE.match(str(ft)):
            by_type.setdefault(str(ft), []).append(ts)
    if not diagnosed_total:
        return []
    all_ts = [ts for stamps in by_type.values() for ts in stamps]
    if cutoff is not None:
        start, end = cutoff, max([now] + all_ts)
    elif all_ts:
        start, end = min(all_ts), max(all_ts)
    else:
        return []
    span_days = (end - start).total_seconds() / 86400
    midpoint = start + (end - start) / 2
    items = []
    for ft, stamps in by_type.items():
        if len(stamps) < RECURRENCE_MIN_COUNT:
            continue
        stamps = sorted(stamps)
        first_half = sum(1 for ts in stamps if ts < midpoint)
        second_half = len(stamps) - first_half
        if span_days <= 0 or first_half == second_half:
            trend = "stable"
        elif second_half > first_half:
            trend = "increasing"
        else:
            trend = "decreasing"
        items.append({
            "failure_type_id": ft,
            "count": len(stamps),
            "share_of_diagnosed": round(len(stamps) / diagnosed_total, 4),
            "first_seen": stamps[0].isoformat(),
            "last_seen": stamps[-1].isoformat(),
            "trend": trend,
            "first_half_count": first_half,
            "second_half_count": second_half,
            "frequency_per_week": (
                round(len(stamps) * 7 / span_days, 2)
                if span_days >= 1 else None),
            "fix_steps": generic_fix_steps(ft),
        })
    items.sort(key=lambda i: (-i["count"], i["failure_type_id"]))
    return items[:10]


def aggregate(records, *, days=None, baseline_minutes=None, now=None):
    now = now or datetime.now(timezone.utc)
    if days is not None:
        cutoff = now - timedelta(days=days)
        records = [r for r in records
                   if datetime.fromisoformat(r["ts"]) >= cutoff]
    total = len(records)
    counts = Counter(r["outcome"] for r in records)
    durations = [r["duration_ms"] for r in records]
    top = Counter(r["failure_type_id"] for r in records
                  if r["outcome"] == "diagnosed" and r["failure_type_id"])
    report = {
        "window_days": days,
        "total_analyses": total,
        "diagnosed": counts.get("diagnosed", 0),
        "abstained": counts.get("abstained", 0),
        "failed": counts.get("failed", 0),
        "diagnosis_rate": (round(counts.get("diagnosed", 0) / total, 4)
                           if total else None),
        "abstention_rate": (round(counts.get("abstained", 0) / total, 4)
                            if total else None),
        "median_duration_ms": (int(statistics.median(durations))
                               if durations else None),
        "top_failure_types": [
            {"failure_type_id": ft, "count": n}
            for ft, n in top.most_common(10)],
        "recurring_failure_types": recurrence(
            records, days=days, now=now),
    }
    if baseline_minutes is not None:
        if baseline_minutes <= 0:
            raise MetricsError("baseline minutes must be positive")
        saved = counts.get("diagnosed", 0) * baseline_minutes
        report["estimated_time_saved"] = {
            "estimate": True,
            "baseline_minutes_per_diagnosis": baseline_minutes,
            "estimated_minutes_saved": round(saved, 1),
            "note": ("Estimate only: diagnosed count multiplied by the "
                     "owner-configured baseline; not measured."),
        }
    return report


def _recurrence_lines(report, md):
    items = report.get("recurring_failure_types") or []
    if not items:
        return ["Recurring failure types: none detected (a type must "
                "be diagnosed at least twice in the window)."]
    lines = ["### Recurring failure types" if md
             else "Recurring failure types:"]
    for item in items:
        rate = (f", {item['frequency_per_week']}/week"
                if item.get("frequency_per_week") is not None else "")
        prefix = "- " if md else "  "
        lines.append(
            f"{prefix}{item['failure_type_id']}: {item['count']} times "
            f"({item['share_of_diagnosed']:.1%} of diagnoses{rate}), "
            f"trend {item['trend']} "
            f"({item['first_half_count']} first half, "
            f"{item['second_half_count']} second half), "
            f"first {item['first_seen'][:10]}, "
            f"last {item['last_seen'][:10]}")
        for step in item.get("fix_steps") or []:
            lines.append(f"{'  - ' if md else '    - '}{step}")
    return lines


def render_report(report, fmt="text"):
    if fmt == "json":
        return json.dumps(report, indent=2)
    lines = []
    md = fmt == "markdown"
    lines.append("## AutoRCA diagnosis report" if md
                 else "AutoRCA diagnosis report")
    window = report["window_days"]
    lines.append(f"Window: {'last %d days' % window if window else 'all recorded'}")
    if report["total_analyses"] == 0:
        lines.append("No analyses recorded. Enable metrics with "
                     "AUTORCA_METRICS_DIR and run an analysis first.")
        lines.extend(_recurrence_lines(report, md))
        return "\n".join(lines)
    lines.append(f"Analyses: {report['total_analyses']}")
    lines.append(f"Diagnosed: {report['diagnosed']} "
                 f"({report['diagnosis_rate']:.1%})")
    lines.append(f"Abstained: {report['abstained']} "
                 f"({report['abstention_rate']:.1%})")
    lines.append(f"Failed: {report['failed']}")
    lines.append(f"Median duration: {report['median_duration_ms']} ms")
    if report["top_failure_types"]:
        lines.append("Top failure types:")
        for item in report["top_failure_types"]:
            prefix = "- " if md else "  "
            lines.append(f"{prefix}{item['failure_type_id']}: {item['count']}")
    lines.extend(_recurrence_lines(report, md))
    estimate = report.get("estimated_time_saved")
    if estimate:
        lines.append(
            f"Estimated time saved: "
            f"{estimate['estimated_minutes_saved']} minutes "
            f"(estimate: {report['diagnosed']} diagnoses x "
            f"{estimate['baseline_minutes_per_diagnosis']} baseline "
            f"minutes each; not measured)")
    return "\n".join(lines)
