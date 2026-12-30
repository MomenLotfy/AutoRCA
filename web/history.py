"""Opt-in investigation history store (Wave 4c).

This module is the only new filesystem writer in Wave 4 and is
allowlisted explicitly in tests/test_access_boundary.py for exactly
this job: append/read/prune its own JSONL file under the
owner-configured AUTORCA_HISTORY_DIR. Nothing else may use it to touch
the filesystem.

Contract:
- Off unless the owner configures a directory (web_app decides that;
  this store is only constructed when history is enabled).
- Records are redacted summaries built by web_app from the already
  redacted response. This module never sees raw source content, source
  paths, or the access token, and it stores the record dict as given.
- Directory mode 0700, file mode 0600, mirroring the token file
  discipline. A symlinked directory/file, a foreign owner, or wider
  permissions are refused, never silently accepted or chmodded.
- Retention: last MAX_HISTORY_RECORDS records. Each append rewrites
  the bounded file atomically (temp file in the same directory +
  os.replace), so a crash cannot leave a half-written history and
  corrupt lines are dropped on the next write and skipped on read.
- All file operations are relative to an O_NOFOLLOW directory fd, so
  swapping a path component after the check cannot redirect the write.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import threading
from pathlib import Path
from typing import Dict, List, Optional

HISTORY_FILENAME = "history.jsonl"
MAX_HISTORY_RECORDS = 200
MAX_HISTORY_FILE_BYTES = 16 * 1024 * 1024
MAX_HISTORY_RECORD_BYTES = 128 * 1024

_HISTORY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

# One lock for the whole process: handler threads construct a store per
# request, so an instance lock would not serialize appends.
_LOCK = threading.Lock()


class HistoryError(OSError):
    """History could not be read or written. Messages carry no paths."""


def is_valid_history_id(value: object) -> bool:
    return isinstance(value, str) and bool(_HISTORY_ID_RE.match(value))


class HistoryStore:
    """Bounded JSONL store of redacted investigation summaries."""

    def __init__(self, directory) -> None:
        self.directory = Path(directory)

    @property
    def path(self) -> Path:
        return self.directory / HISTORY_FILENAME

    def append(self, record: Dict) -> str:
        """Store one summary record, pruning to the retention cap."""
        if not isinstance(record, dict) or not is_valid_history_id(record.get("id")):
            raise HistoryError("history record has no valid id")
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        if len(line.encode("utf-8")) > MAX_HISTORY_RECORD_BYTES:
            raise HistoryError("history record is too large")
        with _LOCK:
            dir_fd = self._open_directory(create=True)
            try:
                records = self._read_records(dir_fd)
                records.append(record)
                records = records[-MAX_HISTORY_RECORDS:]
                self._write_records(dir_fd, records)
            finally:
                os.close(dir_fd)
        return record["id"]

    def list_records(self, limit: int = MAX_HISTORY_RECORDS) -> List[Dict]:
        """Newest first. Missing directory/file means no history yet."""
        with _LOCK:
            try:
                dir_fd = self._open_directory(create=False)
            except FileNotFoundError:
                return []
            try:
                records = self._read_records(dir_fd)
            finally:
                os.close(dir_fd)
        limit = max(0, min(limit, MAX_HISTORY_RECORDS))
        return list(reversed(records[-limit:])) if limit else []

    def get_record(self, record_id: str) -> Optional[Dict]:
        """One record by id, or None. Malformed ids never reach disk."""
        if not is_valid_history_id(record_id):
            return None
        for record in self.list_records():
            if record.get("id") == record_id:
                return record
        return None

    def _open_directory(self, create: bool) -> int:
        if create:
            try:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError:
                raise HistoryError("history directory could not be created") from None
        flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            dir_fd = os.open(str(self.directory), flags)
        except FileNotFoundError:
            raise
        except OSError:
            raise HistoryError("history directory could not be opened safely") from None
        try:
            info = os.fstat(dir_fd)
            if not stat.S_ISDIR(info.st_mode):
                raise HistoryError("history path is not a directory")
            if info.st_uid != os.geteuid():
                raise HistoryError("history directory must be owned by the current user")
            if info.st_mode & 0o077:
                raise HistoryError(
                    "history directory must not be accessible by group or others "
                    "(chmod 700)"
                )
        except BaseException:
            os.close(dir_fd)
            raise
        return dir_fd

    def _read_records(self, dir_fd: int) -> List[Dict]:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(HISTORY_FILENAME, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return []
        except OSError:
            raise HistoryError("history file could not be opened safely") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise HistoryError("history path is not a regular file")
            if info.st_uid != os.geteuid():
                raise HistoryError("history file must be owned by the current user")
            if info.st_mode & 0o077:
                raise HistoryError(
                    "history file must not be accessible by group or others "
                    "(chmod 600)"
                )
            if info.st_size > MAX_HISTORY_FILE_BYTES:
                raise HistoryError("history file is too large")
            chunks = []
            remaining = MAX_HISTORY_FILE_BYTES + 1
            while remaining > 0:
                chunk = os.read(fd, min(remaining, 65536))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > MAX_HISTORY_FILE_BYTES:
                raise HistoryError("history file is too large")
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
                continue  # corrupt/partial line: skipped, never fatal
            if isinstance(record, dict) and is_valid_history_id(record.get("id")):
                records.append(record)
        return records[-MAX_HISTORY_RECORDS:]

    def _write_records(self, dir_fd: int, records: List[Dict]) -> None:
        payload = "".join(
            json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
            for record in records
        ).encode("utf-8")
        tmp_name = f".{HISTORY_FILENAME}.tmp-{secrets.token_hex(8)}"
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        except OSError:
            raise HistoryError("history file could not be written") from None
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        except OSError:
            os.close(fd)
            self._unlink_quietly(dir_fd, tmp_name)
            raise HistoryError("history file could not be written") from None
        os.close(fd)
        try:
            os.replace(tmp_name, HISTORY_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
        except OSError:
            self._unlink_quietly(dir_fd, tmp_name)
            raise HistoryError("history file could not be written") from None

    @staticmethod
    def _unlink_quietly(dir_fd: int, name: str) -> None:
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass
