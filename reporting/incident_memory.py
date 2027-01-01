"""Opt-in local incident memory: learn from past diagnosed incidents.

Off unless AUTORCA_MEMORY_DIR names an absolute directory. When on,
each diagnosed single-incident CLI analysis records one fingerprint:
timestamp, failure type id, source kinds, environment, and key
evidence *names* only (env var / input / secret / module / missing
reference / failed test nodeids, taken from supporting observation
data and whitelist-validated). Never raw evidence, paths, repo names,
or secret values; an unsafe name is dropped, never stored.

A resolution note is recorded only when the owner supplies one
(`autorca analyze --resolution "..."` or, after the fact,
`autorca remember --resolution "..."`); it is whitespace-collapsed,
length-capped and redacted before storage.

On a new diagnosis, past incidents match deterministically: same
failure type AND at least one overlapping evidence name. The report
then says how many times it was seen before and the last recorded
resolution. No match, an abstention, or memory off: nothing is
claimed and nothing is recorded for an abstention.

Directory 0700, file 0600, O_NOFOLLOW, foreign owner or wider
permissions refused (same discipline as web/history.py and
reporting/metrics.py). Corrupt lines are skipped on read, never
fatal. Retention: last MAX_RECORDS records.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path

from redaction import redact_text
from reporting.metrics import ENVIRONMENTS, SOURCE_KINDS

MEMORY_FILENAME = "incident_memory.jsonl"
MAX_RECORDS = 1000
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_NAMES = 10
MAX_RESOLUTION_CHARS = 500
_FT_RE = re.compile(r"^FT\d{3}$")
# Evidence names are identifiers, not sentences: no spaces, no "=",
# so a "NAME=value" pair can never be stored as a name.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-/]{0,119}$")
_NAME_KEYS = ("variable", "key", "name", "module", "missing")
_LOCK = threading.Lock()


class MemoryError(OSError):
    """Incident memory could not be read or written. No paths in messages."""


def memory_dir_from_env(env=None):
    env = os.environ if env is None else env
    raw = (env.get("AUTORCA_MEMORY_DIR") or "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        raise MemoryError("AUTORCA_MEMORY_DIR must be an absolute path")
    return path


def clean_resolution(text):
    """Owner resolution note, safe to store and show; raises if empty."""
    cleaned = " ".join(str(text or "").split())[:MAX_RESOLUTION_CHARS]
    if not cleaned:
        raise MemoryError("resolution must not be empty")
    return redact_text(cleaned)


def _clean_name(value):
    if value is None:
        return None
    text = str(value).strip()
    if not text or not _SAFE_NAME.match(text):
        return None
    if redact_text(text) != text:
        return None  # looked secret-like; drop it, never store it
    return text


def evidence_names_from_result(result):
    """Key evidence names from observations supporting the selection."""
    selected = getattr(result, "selected", None)
    if selected is None:
        return []
    evidence_by_id = {e.get("id"): e
                      for e in getattr(result, "evidence_list", []) or []}
    obs_by_id = {o.id: o for o in getattr(result, "observations", []) or []}
    names = set()
    for link in getattr(selected, "links", []) or []:
        if getattr(link, "relation", None) not in (None, "supports"):
            continue
        evidence = evidence_by_id.get(getattr(link, "evidence_id", None)) or {}
        obs = obs_by_id.get(evidence.get("observation_id"))
        if obs is None:
            continue
        data = obs.data or {}
        for key in _NAME_KEYS:
            name = _clean_name(data.get(key))
            if name:
                names.add(name)
        nodeids = data.get("failed_nodeids")
        if nodeids:
            for nodeid in str(nodeids).split(","):
                name = _clean_name(nodeid)
                if name:
                    names.add(name)
    return sorted(names)[:MAX_EVIDENCE_NAMES]


def fingerprint_from_result(result, *, source_kinds, environment):
    """Fingerprint dict for a diagnosed result, else None."""
    decision = getattr(result, "decision", None)
    selected = getattr(result, "selected", None)
    if decision is None or getattr(decision, "status", None) != "diagnosed" \
            or selected is None:
        return None
    failure_type_id = getattr(selected, "failure_type_id", None)
    if not failure_type_id or not _FT_RE.match(str(failure_type_id)):
        return None
    if environment not in ENVIRONMENTS:
        raise MemoryError("invalid memory environment")
    return {
        "failure_type_id": str(failure_type_id),
        "source_kinds": sorted({k for k in source_kinds if k in SOURCE_KINDS}),
        "environment": environment,
        "evidence_names": evidence_names_from_result(result),
    }


def build_record(fingerprint, *, resolution=None, timestamp=None):
    ts = timestamp or datetime.now(timezone.utc)
    return {
        "ts": ts.astimezone(timezone.utc).isoformat(),
        "failure_type_id": fingerprint["failure_type_id"],
        "source_kinds": list(fingerprint["source_kinds"]),
        "environment": fingerprint["environment"],
        "evidence_names": list(fingerprint["evidence_names"]),
        "resolution": clean_resolution(resolution) if resolution else None,
    }


def _valid_record(record):
    try:
        if not isinstance(record, dict):
            return False
        datetime.fromisoformat(record["ts"])
        resolution = record["resolution"]
        return (
            bool(_FT_RE.match(str(record["failure_type_id"])))
            and record["environment"] in ENVIRONMENTS
            and isinstance(record["source_kinds"], list)
            and all(k in SOURCE_KINDS for k in record["source_kinds"])
            and isinstance(record["evidence_names"], list)
            and len(record["evidence_names"]) <= MAX_EVIDENCE_NAMES
            and all(isinstance(n, str) and _SAFE_NAME.match(n)
                    for n in record["evidence_names"])
            and (resolution is None
                 or (isinstance(resolution, str)
                     and 0 < len(resolution) <= MAX_RESOLUTION_CHARS))
        )
    except (KeyError, TypeError, ValueError):
        return False


class MemoryStore:
    def __init__(self, directory):
        self.directory = Path(directory)

    def append(self, record):
        if not _valid_record(record):
            raise MemoryError("invalid incident memory record")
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

    def attach_resolution(self, resolution, *, failure_type_id=None):
        """Set the resolution on the most recent matching record.

        Returns the updated record, or None when nothing matches.
        """
        cleaned = clean_resolution(resolution)
        if failure_type_id is not None and not _FT_RE.match(str(failure_type_id)):
            raise MemoryError("invalid failure type")
        with _LOCK:
            try:
                dir_fd = self._open_directory(create=False)
            except FileNotFoundError:
                return None
            try:
                records = self._read(dir_fd)
                for record in reversed(records):
                    if failure_type_id is None \
                            or record["failure_type_id"] == failure_type_id:
                        record["resolution"] = cleaned
                        self._write(dir_fd, records[-MAX_RECORDS:])
                        return record
                return None
            finally:
                os.close(dir_fd)

    def _open_directory(self, create):
        if create:
            try:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError:
                raise MemoryError(
                    "incident memory directory could not be created") from None
        flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
        try:
            dir_fd = os.open(str(self.directory), flags)
        except FileNotFoundError:
            raise
        except OSError:
            raise MemoryError(
                "incident memory directory could not be opened safely") from None
        try:
            info = os.fstat(dir_fd)
            if not stat.S_ISDIR(info.st_mode):
                raise MemoryError("incident memory path is not a directory")
            if info.st_uid != os.geteuid():
                raise MemoryError(
                    "incident memory directory must be owned by the current user")
            if info.st_mode & 0o077:
                raise MemoryError(
                    "incident memory directory must not be accessible by "
                    "group or others (chmod 700)")
        except BaseException:
            os.close(dir_fd)
            raise
        return dir_fd

    def _read(self, dir_fd):
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open(MEMORY_FILENAME, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return []
        except OSError:
            raise MemoryError(
                "incident memory file could not be opened safely") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise MemoryError(
                    "incident memory file is not a regular owned file")
            if info.st_mode & 0o077:
                raise MemoryError(
                    "incident memory file must not be accessible by group "
                    "or others (chmod 600)")
            if info.st_size > MAX_FILE_BYTES:
                raise MemoryError("incident memory file is too large")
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
            json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n"
            for r in records
        ).encode()
        tmp = f".{MEMORY_FILENAME}.tmp-{secrets.token_hex(8)}"
        flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open(tmp, flags, 0o600, dir_fd=dir_fd)
        except OSError:
            raise MemoryError("incident memory file could not be written") from None
        try:
            view = memoryview(payload)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        except OSError:
            os.close(fd)
            self._unlink(dir_fd, tmp)
            raise MemoryError("incident memory file could not be written") from None
        os.close(fd)
        try:
            os.replace(tmp, MEMORY_FILENAME,
                       src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
        except OSError:
            self._unlink(dir_fd, tmp)
            raise MemoryError("incident memory file could not be written") from None

    @staticmethod
    def _unlink(dir_fd, name):
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass


def find_matches(records, fingerprint):
    """Past records with same FT and overlapping evidence names."""
    names = set(fingerprint.get("evidence_names") or [])
    if not names:
        return []  # no key names: no similarity claim is possible
    return [
        record for record in records or []
        if _valid_record(record)
        and record["failure_type_id"] == fingerprint["failure_type_id"]
        and names.intersection(record["evidence_names"])
    ]


def seen_before(records, fingerprint):
    """Summary dict for the report, or None when there is no match."""
    matches = find_matches(records, fingerprint)
    if not matches:
        return None
    names = set(fingerprint.get("evidence_names") or [])
    matched_names = sorted({
        name for record in matches for name in record["evidence_names"]
        if name in names
    })
    last_resolution = None
    for record in reversed(matches):
        if record.get("resolution"):
            last_resolution = redact_text(record["resolution"])
            break
    return {
        "count": len(matches),
        "last_seen": matches[-1]["ts"],
        "matched_evidence_names": matched_names,
        "last_resolution": last_resolution,
    }


def record_and_match(result, *, source_kinds, environment,
                     resolution=None, env=None):
    """Match against memory, then record this diagnosis.

    Returns the seen-before summary (or None). Matching happens before
    recording, so an incident never counts itself. Memory off or an
    abstention: returns None and records nothing.
    """
    directory = memory_dir_from_env(env)
    if directory is None:
        return None
    fingerprint = fingerprint_from_result(
        result, source_kinds=source_kinds, environment=environment)
    if fingerprint is None:
        return None
    store = MemoryStore(directory)
    summary = seen_before(store.list_records(), fingerprint)
    store.append(build_record(fingerprint, resolution=resolution))
    return summary


def remember_resolution(resolution, *, failure_type_id=None, env=None):
    """Attach a resolution to the most recent recorded incident."""
    directory = memory_dir_from_env(env)
    if directory is None:
        raise MemoryError(
            "incident memory is off: set AUTORCA_MEMORY_DIR to an "
            "absolute directory first")
    record = MemoryStore(directory).attach_resolution(
        resolution, failure_type_id=failure_type_id)
    if record is None:
        raise MemoryError(
            "no recorded incident to attach the resolution to; "
            "run a diagnosed analysis with memory on first")
    return record
