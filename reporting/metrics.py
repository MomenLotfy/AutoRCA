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
    estimate = report.get("estimated_time_saved")
    if estimate:
        lines.append(
            f"Estimated time saved: "
            f"{estimate['estimated_minutes_saved']} minutes "
            f"(estimate: {report['diagnosed']} diagnoses x "
            f"{estimate['baseline_minutes_per_diagnosis']} baseline "
            f"minutes each; not measured)")
    return "\n".join(lines)
