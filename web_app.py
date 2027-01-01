"""
web_app.py
-----------------------------------------------------------------------------
واجهة الويب. من Sprint 5B كل قراءة ملف بتمر على `access.AccessPolicy`:

  * الجذور إلزامية — الخادم بيرفض البدء بلا `AUTORCA_ALLOWED_ROOTS`، حتى
    على loopback. مفيش حالة "بلا جذور = مسموح".
  * التوكن إلزامي: `AUTORCA_WEB_TOKEN` أو `AUTORCA_WEB_TOKEN_FILE` أو ملف
    مولّد بـ0600. التوكن عمره ما بيتطبع ولا بيتسجل — بيتطبع مسار الملف بس.
  * فحص الطلب قبل قراءة الجسم: Host، Origin، Content-Type، ثم المصادقة،
    وبعدها الـrate limit. المصادقة قبل الحد عشان طلب بتوكن غلط ما يقفلش
    الباب على المستخدم الشرعي.
  * حدود: حجم الطلب، حجم الملف (من السياسة)، مهلة قراءة، وسقف تحليلات
    متزامنة.
  * كل رفض مسار بيرجع رسالة واحدة (`AccessDenied`) — مفيش تفريق بين
    "مش موجود" و"برّه الجذر" و"مش مسموح".

المحرك الحتمي ما بيعرفش حاجة عن أي ده: بياخد `Dict[str, str]` زي ما هو.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import hmac
import json
import logging
import mimetypes
import os
import re
import secrets
import signal
import socket
import stat
import sys
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from access import (
    AccessDenied,
    AccessPolicy,
    PlatformUnsupported,
    ResourceTooLarge,
)
from access.platform import ensure_supported_platform
from collectors.file_collector import FileCollector, FileCollectorError
from collectors.git_collector import (
    GitCollector,
    GitCollectorError,
    GitRefValidationError,
    live_subprocess_count,
    terminate_all_subprocesses,
    validate_commit_ref,
)
from engine.deadline import Cancelled, Deadline, DeadlineExceeded
from llm import LLMAnalysisService, LLMClientError, OpenAICompatibleLLMClient
from llm.openai_client import LLMOutputError
from pipeline import AnalysisPipeline, PipelineInput
from redaction import install_log_filter, redact_structure, redact_text
from reporting.fix_suggestion import suggest_fix
from rca_request.rca_request_builder import RCARequestBuilder, RepositoryContext
from validation.final_rca_validator import FinalRCAValidationError
from version import __version__
from web.history import HistoryError, HistoryStore, is_valid_history_id

PROJECT_ROOT = Path(__file__).resolve().parent
STATIC_ROOT = PROJECT_ROOT / "web" / "static"
RULES_CONFIG = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_REQUEST_BYTES = 64 * 1024
# Wave 4b: multipart upload ceiling. The whole request body (all parts)
# must fit in 32 MiB; each uploaded file must also fit the per-file cap
# (settings.max_file_bytes, default 8 MiB). Enforced before and during
# the body read, never after an unbounded read.
MAX_UPLOAD_TOTAL_BYTES = 32 * 1024 * 1024
MAX_MULTIPART_PARTS = 16
MAX_MULTIPART_HEADER_BYTES = 8 * 1024
MAX_MULTIPART_FIELD_BYTES = 16 * 1024
READ_TIMEOUT_SECONDS = 10
MAX_CONCURRENT_ANALYSES = 8
# ميزانية الطلب الواحد كاملة، ومنها بيتخصم وقت الـLLM.
REQUEST_BUDGET_SECONDS = 120.0
LLM_TIMEOUT_SECONDS = 60.0
# مدة التصفية عند الإيقاف: الطلبات الجارية بتاخد وقتها، والجديدة بتاخد 503.
SHUTDOWN_GRACE_SECONDS = 12.0
LLM_ERROR_CODES = (
    "LLM_TIMEOUT",
    "LLM_CLIENT_ERROR",
    "LLM_OUTPUT_INVALID",
    "LLM_OUTPUT_REJECTED",
    "LLM_UNEXPECTED_ERROR",
)

# سقف حجم الملف الافتراضي (المواصفات §٣.٤) والسقف الصلب.
DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES_CEILING = 64 * 1024 * 1024

# أقل طول مقبول لتوكن في ملف — أقصر من كده يبقى ملف تالف، مش توكن.
TOKEN_FILE_MIN_LENGTH = 16

LOG = logging.getLogger("autorca.web")

_QUERY_STRING_RE = re.compile(r"\?[^\s\"]*")

# أي شكل مسار مطلق في نص سجل بيتشال: السجل بيوصف الحدث، مش المكان.
_ABSOLUTE_PATH_RE = re.compile(r"(?<![\w.])/(?:[^\s:'\"]+)")


def _strip_paths(text: str) -> str:
    """بيشيل أي مسار مطلق من نص قبل ما يتكتب في السجل."""
    return _ABSOLUTE_PATH_RE.sub("<path>", text)


class AnalysisRequestError(ValueError):
    pass


class TokenConfigError(RuntimeError):
    """فشل إعداد التوكن. الرسالة بتوصف المشكلة، وعمرها ما فيها قيمة التوكن."""


@dataclass(frozen=True)
class WebSettings:
    """
    إعدادات تشغيل الواجهة.

    `allowed_roots` إلزامية عمليًا: الخادم بيرفض البدء بلا جذور، وأي طلب
    تحليل بلا جذور بيترفض برسالة موحدة (fail closed).

    `max_file_bytes` سقف القراءة الفعلي لكل مصدر، وبيتحكم فيه
    `AUTORCA_MAX_FILE_BYTES` (الافتراضي 8 MB، والسقف الصلب 64 MB).
    """

    host: str = "127.0.0.1"
    token: Optional[str] = None
    rate_limit: int = 10
    rate_window_seconds: int = 60
    allowed_roots: Tuple[Path, ...] = ()
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    # Wave 4c: investigation history is opt-in. None (the default) means
    # off: nothing is stored and no file is created. Set only via
    # AUTORCA_HISTORY_DIR (absolute path); see web/history.py.
    history_dir: Optional[Path] = None

    @property
    def is_loopback(self) -> bool:
        return self.host in LOOPBACK_HOSTS

    @property
    def requires_token(self) -> bool:
        return self.token is not None


def _env_int(env: Dict[str, str], name: str, default: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise AnalysisRequestError(f"{name} must be a whole number, got '{raw}'.") from exc
    if value < 1:
        raise AnalysisRequestError(f"{name} must be 1 or greater, got {value}.")
    return value


def load_settings(env: Optional[Dict[str, str]] = None) -> WebSettings:
    env = dict(os.environ if env is None else env)
    token = (env.get("AUTORCA_WEB_TOKEN") or "").strip() or None
    host = (env.get("AUTORCA_WEB_HOST") or "127.0.0.1").strip() or "127.0.0.1"
    rate_limit = _env_int(env, "AUTORCA_RATE_LIMIT", 10)
    rate_window = _env_int(env, "AUTORCA_RATE_WINDOW_SECONDS", 60)
    max_file_bytes = _env_int(env, "AUTORCA_MAX_FILE_BYTES", DEFAULT_MAX_FILE_BYTES)
    if max_file_bytes > MAX_FILE_BYTES_CEILING:
        raise AnalysisRequestError(
            f"AUTORCA_MAX_FILE_BYTES must be {MAX_FILE_BYTES_CEILING} or less "
            f"(the hard ceiling), got {max_file_bytes}."
        )
    history_raw = (env.get("AUTORCA_HISTORY_DIR") or "").strip()
    history_dir = Path(history_raw).expanduser() if history_raw else None
    if history_dir is not None and not history_dir.is_absolute():
        raise AnalysisRequestError(
            "AUTORCA_HISTORY_DIR must be an absolute path, or unset to "
            "keep history off."
        )
    roots_raw = env.get("AUTORCA_ALLOWED_ROOTS") or ""
    allowed_roots = tuple(
        Path(part).expanduser().resolve()
        for part in roots_raw.split(os.pathsep)
        if part.strip()
    )
    return WebSettings(
        host=host,
        token=token,
        rate_limit=rate_limit,
        rate_window_seconds=rate_window,
        allowed_roots=allowed_roots,
        max_file_bytes=max_file_bytes,
        history_dir=history_dir,
    )


# ----------------------------------------------------------------------
# التوكن
# ----------------------------------------------------------------------
def default_token_path(env: Optional[Dict[str, str]] = None) -> Path:
    """
    موقع ملف التوكن الافتراضي: `$XDG_RUNTIME_DIR/autorca/web.token` لو
    المتغير موجود، وإلا `~/.config/autorca/web.token`.
    """
    env = dict(os.environ if env is None else env)
    runtime_dir = (env.get("XDG_RUNTIME_DIR") or "").strip()
    if runtime_dir:
        return Path(runtime_dir) / "autorca" / "web.token"
    return Path.home() / ".config" / "autorca" / "web.token"


def read_token_file(path: str | os.PathLike) -> str:
    """
    بيقرأ التوكن من ملف، وبيرفض: symlink، ملف مش عادي، مالك مختلف، صلاحيات
    أوسع من 0600، ملف فاضي أو أقصر من الحد. الرسالة بتقول المشكلة والمسار،
    وعمرها ما بتقول قيمة التوكن.
    """
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        raise TokenConfigError(f"The token file does not exist: {path}") from None
    except OSError:
        raise TokenConfigError(f"The token file could not be opened safely: {path}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TokenConfigError(f"The token file is not a regular file: {path}")
        if info.st_uid != os.geteuid():
            raise TokenConfigError(f"The token file must be owned by the current user: {path}")
        if info.st_mode & 0o077:
            raise TokenConfigError(
                f"The token file must not be readable or writable by group or others "
                f"(chmod 600): {path}"
            )
        raw = os.read(fd, 4096)
    finally:
        os.close(fd)

    token = raw.decode("utf-8", errors="replace").strip()
    if len(token) < TOKEN_FILE_MIN_LENGTH:
        raise TokenConfigError(f"The token file is empty or too short: {path}")
    return token


def write_token_file(path: Path, token: str) -> None:
    """بيكتب توكن جديد في ملف 0600 جوه مجلد 0700، وبيرفض لو الملف موجود."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)


def resolve_token(env: Optional[Dict[str, str]] = None) -> Tuple[str, Optional[Path]]:
    """
    ترتيب مصادر التوكن (المواصفات §٣.٥):

      1. `AUTORCA_WEB_TOKEN` — الأولوية القصوى، ومفيش ملف.
      2. `AUTORCA_WEB_TOKEN_FILE` — ملف محدد صراحة؛ لو مش موجود = خطأ.
      3. الموقع الافتراضي: موجود → بيتقرأ؛ مش موجود → بيتولّد ويتكتب 0600.

    بيرجّع (التوكن، مسار الملف أو None).
    """
    env = dict(os.environ if env is None else env)

    inline = (env.get("AUTORCA_WEB_TOKEN") or "").strip()
    if inline:
        return inline, None

    explicit = (env.get("AUTORCA_WEB_TOKEN_FILE") or "").strip()
    if explicit:
        return read_token_file(explicit), Path(explicit)

    path = default_token_path(env)
    if path.exists():
        return read_token_file(path), path

    token = secrets.token_urlsafe(32)
    write_token_file(path, token)
    return token, path


# ----------------------------------------------------------------------
# الحدود
# ----------------------------------------------------------------------
class RateLimiter:
    """حد بسيط لعدد الطلبات لكل عميل داخل نافذة زمنية متحركة."""

    def __init__(self) -> None:
        self._events: Dict[str, list] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: int, now: Optional[float] = None) -> Tuple[bool, float]:
        moment = time.monotonic() if now is None else now
        with self._lock:
            events = [stamp for stamp in self._events.get(key, []) if moment - stamp < window_seconds]
            if len(events) >= limit:
                self._events[key] = events
                retry_after = window_seconds - (moment - events[0])
                return False, max(retry_after, 0.0)
            events.append(moment)
            self._events[key] = events
            return True, 0.0

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


def token_matches(provided: Optional[str], settings: WebSettings) -> bool:
    """مقارنة بثبات زمني. مفيش توكن مضبوط = مفيش وصول (fail closed)."""
    if not settings.token:
        return False
    if not provided:
        return False
    return hmac.compare_digest(provided, settings.token)


def _host_name(host_header: str) -> str:
    """بيشيل البورت من هيدر Host، وبيتعامل مع صيغة [::1]:5000."""
    value = (host_header or "").strip()
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end != -1 else value
    if ":" in value:
        return value.rsplit(":", 1)[0]
    return value


def _request_policy(settings: WebSettings) -> AccessPolicy:
    """
    بيبني سياسة وصول لطلب واحد من الجذور المضبوطة. بلا جذور → رفض موحد
    (fail closed) بدل أي مسار مفتوح.
    """
    try:
        return AccessPolicy.from_roots(
            [str(root) for root in settings.allowed_roots],
            max_bytes=settings.max_file_bytes,
        )
    except ValueError:
        raise AccessDenied("no allowed roots configured") from None


@lru_cache(maxsize=1)
def _static_policy() -> AccessPolicy:
    """سياسة قراءة ملفات الواجهة الثابتة (من مجلد التثبيت، مش من بيانات المستخدم)."""
    return AccessPolicy.from_roots([str(STATIC_ROOT)], max_bytes=DEFAULT_MAX_FILE_BYTES)


def _read_source(policy: AccessPolicy, requested: str) -> str:
    """
    بيقرأ مصدرًا نصيًا واحدًا من طبقة الوصول. النص نفسه هو اللي بيوصل
    للمحرك (`Dict[str, str]`) — مفيش مسار ولا fd بيعدّي للمحرك.
    """
    authorized = policy.open_text(requested)
    try:
        return FileCollector.collect(authorized)
    finally:
        os.close(authorized.fd)


def _analysis_id() -> str:
    return f"AR{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S%f')[:-3]}"


def _incident_id() -> str:
    return f"INC{secrets.token_hex(6)}"


def resolve_commit_field(payload: dict) -> Optional[str]:
    """
    عقد الـ API لحقل commit — من غير أي str() تحويل ضمني:

    - الحقل مش موجود            → None (السلوك الافتراضي: diff آخر commit)
    - الحقل null                → None (يعني "مش محدد"، زي إنه مش موجود)
    - نص صالح                   → بيتحقق بـ validate_commit_ref ويرجع منظّف
    - نص فاضي أو مسافات بس      → AnalysisRequestError (400)
    - أي نوع تاني (رقم/بوليان/لستة/أوبجكت) → AnalysisRequestError (400)

    أي نوع مش نص بيترفض قبل ما يوصل لـ GitCollector أصلًا.
    """
    if "commit" not in payload:
        return None

    raw = payload["commit"]
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise AnalysisRequestError(
            "The commit field must be a string SHA or reference, not "
            f"{type(raw).__name__}. Leave it out to use the latest commit."
        )
    if not raw.strip():
        raise AnalysisRequestError(
            "The commit field is empty. Leave it out to use the latest commit, "
            "or pass a real SHA or reference."
        )
    try:
        return validate_commit_ref(raw)
    except GitRefValidationError as exc:
        raise AnalysisRequestError(str(exc)) from exc


# Wave 4a/7b: every file-evidence field the web API accepts, mapped to
# its engine source. All of them are server paths read through the same
# _read_source / AccessPolicy path, and each also accepts an in-memory
# upload (UPLOAD_FIELDS below). test_output joined in Wave 7b, when the
# pytest extractor made the field honest support.
SOURCE_FIELDS = (
    ("traceback", "traceback"),
    ("docker_log", "docker_output"),
    ("ci_log", "ci_log"),
    ("test_output", "test_output"),
    ("k8s_pod", "k8s_pod"),
    ("k8s_events", "k8s_events"),
    ("docker_events", "docker_events"),
    ("kernel_log", "kernel_log"),
)


# Wave 4b: upload field name -> source field it supplies. The client
# declares what the content is by choosing the field; the filename and
# any part Content-Type are never trusted for classification.
UPLOAD_FIELDS = {f"{field}_file": field for field, _ in SOURCE_FIELDS}
_SCALAR_FIELDS = {"repo", "environment", "commit", "full_name", "no_diff"} | {
    field for field, _ in SOURCE_FIELDS
}
_ARCHIVE_SUFFIXES = (
    ".zip", ".tar", ".tgz", ".tar.gz", ".gz", ".bz2", ".xz", ".7z",
    ".rar", ".zst", ".lz4", ".cab", ".iso", ".dmg", ".jar", ".war", ".ear",
)
_ARCHIVE_MAGIC = (
    b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00",
    b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd",
)
_BOUNDARY_RE = re.compile(r"^[A-Za-z0-9'()+_,\-./:=? ]{1,70}$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")


def _multipart_boundary(content_type: str) -> Optional[bytes]:
    """Boundary bytes from a multipart/form-data Content-Type, or None."""
    parts = [part.strip() for part in (content_type or "").split(";")]
    if not parts or parts[0].lower() != "multipart/form-data":
        return None
    for part in parts[1:]:
        if part.lower().startswith("boundary="):
            boundary = part[len("boundary="):].strip().strip('"')
            if _BOUNDARY_RE.match(boundary) and not boundary.endswith(" "):
                return boundary.encode("ascii")
            return None
    return None


def _disposition_params(value: str) -> Optional[Dict[str, str]]:
    """Parse `form-data; name="x"; filename="y"`; None if malformed.

    The filename is returned only so the caller can refuse archives by
    extension and detect the browser's empty-file part. It is never
    used as a path, never logged, and never echoed in an error.
    """
    segments = value.split(";")
    if not segments or segments[0].strip().lower() != "form-data":
        return None
    params: Dict[str, str] = {}
    for segment in segments[1:]:
        if "=" not in segment:
            return None
        key, _, raw = segment.partition("=")
        key = key.strip().lower()
        raw = raw.strip()
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            raw = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        if key in params:
            return None
        params[key] = raw
    return params


def _decode_upload(field: str, filename: str, data: bytes, max_file_bytes: int) -> str:
    """Validate one uploaded evidence file and return its text.

    Evidence is text/JSON: binary content and archives are refused, not
    extracted or guessed at. Oversize is ResourceTooLarge (413), the
    same as an oversized path-read file.
    """
    if len(data) > max_file_bytes:
        raise ResourceTooLarge(f"upload field {field} exceeds the per-file cap")
    if not data.strip():
        raise AnalysisRequestError("The uploaded source file is empty.")
    lowered = filename.lower()
    if lowered.endswith(_ARCHIVE_SUFFIXES) or data.startswith(_ARCHIVE_MAGIC) \
            or data[257:262] == b"ustar":
        raise AnalysisRequestError(
            "Archive uploads are not accepted. Upload the extracted text "
            "evidence file itself."
        )
    if b"\x00" in data:
        raise AnalysisRequestError(
            "The uploaded file looks binary. Evidence must be a text or JSON file."
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise AnalysisRequestError(
            "The uploaded file is not UTF-8 text. Evidence must be a text "
            "or JSON file."
        ) from None
    controls = sum(
        1 for char in text
        if (ord(char) < 32 and char not in "\t\n\r\f\v\x1b") or ord(char) == 127
    )
    if controls > max(16, len(text) // 100):
        raise AnalysisRequestError(
            "The uploaded file looks binary. Evidence must be a text or JSON file."
        )
    return text


def parse_multipart_form(
    body: bytes, boundary: bytes, max_file_bytes: int
) -> Tuple[dict, Dict[str, str]]:
    """Parse a bounded multipart body into (scalar payload, uploads).

    uploads maps source field -> decoded text, held in memory only.
    Unknown or duplicate fields are 400: one source, one origin, no
    silent precedence. The body was already size-capped while reading;
    part count, part headers, and scalar fields are capped here too.
    """
    delimiter = b"--" + boundary
    if not body.startswith(delimiter):
        raise AnalysisRequestError("The upload body is not valid multipart data.")
    payload: dict = {}
    uploads: Dict[str, str] = {}
    seen = set()
    pos = len(delimiter)
    for _ in range(MAX_MULTIPART_PARTS + 1):
        if body[pos:pos + 2] == b"--":
            if body[pos + 2:].strip(b"\r\n \t"):
                raise AnalysisRequestError("The upload body is not valid multipart data.")
            return payload, uploads
        if body[pos:pos + 2] == b"\r\n":
            pos += 2
        elif body[pos:pos + 1] == b"\n":
            pos += 1
        else:
            raise AnalysisRequestError("The upload body is not valid multipart data.")
        header_end = body.find(b"\r\n\r\n", pos, pos + MAX_MULTIPART_HEADER_BYTES)
        separator = 4
        if header_end < 0:
            header_end = body.find(b"\n\n", pos, pos + MAX_MULTIPART_HEADER_BYTES)
            separator = 2
        if header_end < 0:
            raise AnalysisRequestError("The upload body is not valid multipart data.")
        disposition = None
        for line in body[pos:header_end].decode("utf-8", "replace").splitlines():
            name, colon, value = line.partition(":")
            if not colon:
                raise AnalysisRequestError("The upload body is not valid multipart data.")
            if name.strip().lower() == "content-disposition":
                if disposition is not None:
                    raise AnalysisRequestError("The upload body is not valid multipart data.")
                disposition = value.strip()
        params = _disposition_params(disposition or "")
        if not params or not _FIELD_NAME_RE.match(params.get("name", "")):
            raise AnalysisRequestError("The upload body is not valid multipart data.")
        field = params["name"]
        if field in seen:
            raise AnalysisRequestError("Duplicate form fields are not accepted.")
        seen.add(field)
        content_start = header_end + separator
        crlf_next = body.find(b"\r\n" + delimiter, content_start)
        lf_next = body.find(b"\n" + delimiter, content_start)
        candidates = [index for index in (crlf_next, lf_next) if index >= 0]
        if not candidates:
            raise AnalysisRequestError("The upload body is incomplete.")
        content_end = min(candidates)
        content = body[content_start:content_end]
        pos = content_end + (2 if body[content_end:content_end + 2] == b"\r\n" else 1) \
            + len(delimiter)
        if field in UPLOAD_FIELDS:
            filename = params.get("filename")
            if filename is None:
                raise AnalysisRequestError("Uploaded evidence must be sent as a file part.")
            if filename == "" and not content:
                continue  # browser file input with nothing chosen
            uploads[UPLOAD_FIELDS[field]] = _decode_upload(
                field, filename, content, max_file_bytes
            )
        elif field in _SCALAR_FIELDS:
            if "filename" in params:
                raise AnalysisRequestError("That field must be sent as a text value.")
            if len(content) > MAX_MULTIPART_FIELD_BYTES:
                raise AnalysisRequestError("A form field is too large.")
            try:
                value = content.decode("utf-8")
            except UnicodeDecodeError:
                raise AnalysisRequestError("Form fields must be UTF-8 text.") from None
            if field == "no_diff":
                lowered = value.strip().lower()
                if lowered not in {"true", "false"}:
                    raise AnalysisRequestError(
                        "The no_diff field must be true or false."
                    )
                payload[field] = lowered == "true"
            else:
                payload[field] = value
        else:
            raise AnalysisRequestError("Unknown form field.")
    raise AnalysisRequestError("Too many form fields.")


def resolve_path_field(payload: dict, field: str) -> str:
    """Strict path-field contract, mirroring resolve_commit_field:

    absent / null / empty string -> "" (not supplied); a string -> stripped;
    any other type -> AnalysisRequestError (400). No implicit str() coercion.
    """
    raw = payload.get(field)
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise AnalysisRequestError(
            f"The {field} field must be a string path, not {type(raw).__name__}."
        )
    return raw.strip()


def resolve_text_field(payload: dict, field: str) -> str:
    """Strict typing for repo/environment/full_name: string or absent/null."""
    raw = payload.get(field)
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise AnalysisRequestError(
            f"The {field} field must be a string, not {type(raw).__name__}."
        )
    return raw.strip()


def expand_user_path(value: str) -> str:
    """Expand a leading ~ or ~user before the allowed-roots check.

    The browser sends the text as typed, so ~/Desktop/AutoRCA must be
    expanded here (the shell would have done it in a terminal).
    Expansion only rewrites the prefix; the result still goes through
    AccessPolicy, so traversal (..), symlink escapes and paths outside
    the allowed roots are still denied. An unknown ~user is left
    unchanged and denied downstream as a relative path.
    """
    if not value.startswith("~"):
        return value
    head, sep, _rest = value.partition("/")
    username = head[1:]
    if username and not all(c.isalnum() or c in "._-" for c in username):
        return value
    expanded = os.path.expanduser(value)
    return expanded if os.path.isabs(expanded) else value


def analyze_incident(
    payload: dict,
    settings: Optional[WebSettings] = None,
    deadline: Optional[Deadline] = None,
    uploads: Optional[Dict[str, str]] = None,
) -> dict:
    """
    حد التنقية الخامس: أي رد بيرجع من الـ API بيتنقى قبل ما يتسلسل، حتى لو
    سر وصل من مصدر لم يمر على تنقية المصادر (أو أعاده الموديل في الشرح).

    `uploads` is source field -> already-validated text held in memory
    (Wave 4b). It is never written to disk and no filename reaches here.

    Wave 4c: when history is enabled (settings.history_dir), one
    redacted summary record is stored after redaction. A storage
    failure is reported in the response flag and never discards the
    deterministic decision. When history is off, the response shape is
    unchanged and nothing is written anywhere.
    """
    result = redact_structure(
        _analyze_incident(payload, settings, deadline=deadline, uploads=uploads)
    )
    resolved = settings or AutoRCAHandler.settings
    if resolved.history_dir is not None:
        result["history"] = _record_history(resolved, result, payload, uploads)
        result = redact_structure(result)
    return result


def _history_source_kinds(payload: dict, uploads: Optional[Dict[str, str]]) -> list:
    """Source kinds supplied, by field name only. Never paths/content."""
    kinds = []
    if isinstance(payload.get("repo"), str) and payload["repo"].strip():
        if payload.get("no_diff") is not True:
            kinds.append("git_diff")
    uploaded = uploads or {}
    for field, _source_name in SOURCE_FIELDS:
        supplied = field in uploaded or (
            isinstance(payload.get(field), str) and payload[field].strip()
        )
        if supplied:
            kinds.append(field)
    return kinds


def _history_record(result: dict, payload: dict, uploads) -> dict:
    """Whitelist summary of the already-redacted response.

    Deliberately excludes: raw evidence and raw_reference text,
    repository/commit/branch, source paths, the token, and all LLM
    output. Extraction failures keep kind/source/error type only; the
    free-text message is not stored.
    """
    deterministic = result.get("deterministic") or {}
    candidates = [
        {
            "id": candidate.get("id"),
            "failure_type_id": candidate.get("failure_type_id"),
            "label": candidate.get("label"),
            "score": candidate.get("score"),
            "score_kind": candidate.get("score_kind"),
            "status": candidate.get("status"),
        }
        for candidate in (deterministic.get("candidates") or [])[:20]
        if isinstance(candidate, dict)
    ]
    selected = next(
        (c for c in candidates if c.get("status") == "selected"), None
    )
    explanation = deterministic.get("explanation")
    return {
        "id": secrets.token_urlsafe(18),
        "recorded_at": datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "environment": deterministic.get("environment"),
        "sources": _history_source_kinds(payload, uploads),
        "status": deterministic.get("status"),
        "reason_code": deterministic.get("reason_code"),
        "root_cause": deterministic.get("root_cause"),
        "failure_type_id": selected.get("failure_type_id") if selected else None,
        "confidence": deterministic.get("confidence"),
        "confidence_kind": deterministic.get("confidence_kind"),
        "severity": deterministic.get("severity"),
        "explanation": explanation[:500] if isinstance(explanation, str) else None,
        "evidence_summary": [
            {
                "id": item.get("id"),
                "source": item.get("source"),
                "polarity": item.get("polarity"),
                "classification_rule_id": item.get("classification_rule_id"),
            }
            for item in (deterministic.get("evidence_summary") or [])[:100]
            if isinstance(item, dict)
        ],
        "candidates": candidates,
        "extraction_failures": [
            {
                "extractor_id": failure.get("extractor_id"),
                "source": failure.get("source"),
                "error_type": failure.get("error_type"),
            }
            for failure in (deterministic.get("extraction_failures") or [])[:20]
            if isinstance(failure, dict)
        ],
    }


def _record_history(settings, result: dict, payload: dict, uploads) -> dict:
    """Best-effort history write. Failure never loses the diagnosis."""
    try:
        record = redact_structure(_history_record(result, payload, uploads))
        record_id = HistoryStore(settings.history_dir).append(record)
    except Exception as exc:  # noqa: BLE001 - diagnosis must survive storage
        LOG.warning("history write failed type=%s", type(exc).__name__)
        return {"enabled": True, "stored": False, "id": None}
    return {"enabled": True, "stored": True, "id": record_id}


def _record_metrics(result, sources, environment, duration_ms) -> None:
    """Opt-in metrics (metrics wave 2); failure warns, never masks.

    Whitelist only, enforced in reporting.metrics: outcome, FT id,
    source kinds (engine names, never paths/content), environment.
    The request environment is already validated against the whitelist
    in _analyze_incident; anything else falls back to "local" here.
    result=None means the pipeline raised: outcome "failed".
    """
    from reporting.metrics import ENVIRONMENTS, outcome_for_status, record_analysis

    try:
        record_analysis(
            outcome=(outcome_for_status(result.decision.status)
                     if result is not None else "failed"),
            duration_ms=duration_ms,
            failure_type_id=(result.selected.failure_type_id
                             if result is not None and result.selected
                             else None),
            source_kinds=list(sources),
            environment=(environment if environment in ENVIRONMENTS
                         else "local"),
        )
    except Exception as exc:  # noqa: BLE001 - diagnosis must survive metrics
        # Type only: an exception message could carry a path.
        LOG.warning("metrics not recorded type=%s", type(exc).__name__)


def _incident_memory(result, sources, environment):
    """Opt-in incident memory (AUTORCA_MEMORY_DIR); best-effort.

    Returns the seen-before summary or None (memory off, abstention,
    or no match: nothing is claimed). Failure warns, never masks.
    Whitelist enforced in reporting.incident_memory: failure type,
    source kinds, environment, key evidence names only.
    """
    from reporting.incident_memory import record_and_match
    from reporting.metrics import ENVIRONMENTS

    try:
        return record_and_match(
            result,
            source_kinds=list(sources),
            environment=(environment if environment in ENVIRONMENTS
                         else "local"),
        )
    except Exception as exc:  # noqa: BLE001 - diagnosis must survive memory
        LOG.warning("incident memory not recorded type=%s",
                    type(exc).__name__)
        return None


def _analyze_incident(
    payload: dict,
    settings: Optional[WebSettings] = None,
    deadline: Optional[Deadline] = None,
    uploads: Optional[Dict[str, str]] = None,
) -> dict:
    settings = settings or AutoRCAHandler.settings

    repo = expand_user_path(resolve_text_field(payload, "repo"))
    environment = resolve_text_field(payload, "environment")
    resolve_text_field(payload, "full_name")  # strict typing; value read later
    no_diff = payload.get("no_diff", False)
    if not isinstance(no_diff, bool):
        raise AnalysisRequestError(
            f"The no_diff field must be a boolean, not {type(no_diff).__name__}."
        )
    source_paths = {field: expand_user_path(resolve_path_field(payload, field))
                    for field, _ in SOURCE_FIELDS}
    uploaded = dict(uploads or {})
    if set(uploaded) - {field for field, _ in SOURCE_FIELDS}:
        raise AnalysisRequestError("Unknown uploaded evidence field.")
    for field in uploaded:
        if source_paths.get(field):
            raise AnalysisRequestError(
                f"The {field} source was given both as a server path and "
                "as an upload. Provide one or the other."
            )
    if not repo and not any(source_paths.values()) and not uploaded:
        raise AnalysisRequestError(
            "No incident data collected. Provide a real Git repository path "
            "or evidence files by path or upload (traceback, logs, "
            "Kubernetes pod/events)."
        )
    if environment not in {"local", "staging", "production"}:
        raise AnalysisRequestError("Environment must be local, staging, or production.")

    # قيمة الـ commit بتتحقق هنا قبل أي استخدام (حتى مع no_diff، لأنها
    # بتظهر في التقرير) — مدخل غير صالح بيرجع 400 برسالة واضحة، مش diff فاضي.
    commit_input = resolve_commit_field(payload)
    if commit_input is not None and not repo:
        raise AnalysisRequestError(
            "The commit field requires a Git repository path; "
            "leave it out when analyzing evidence files only."
        )

    with _request_policy(settings) as policy:
        if not repo:
            # Wave 4a: evidence files only — no repo, no git diff. Every
            # source still goes through the same AccessPolicy read path.
            return _analyze_authorized(
                payload=payload,
                policy=policy,
                repo="",
                environment=environment,
                commit_input=None,
                repo_dir=None,
                source_paths=source_paths,
                uploaded_sources=uploaded,
                deadline=deadline,
            )
        # مسار المستودع بيتحوّل لكائن مفوّض واحد — مفيش مسار خام بيعدّي.
        repo_dir = policy.open_dir(repo)
        # الـfd بتاع الدليل المفوّض بيتقفل في كل المسارات — نجاح أو رفض.
        try:
            return _analyze_authorized(
                payload=payload,
                policy=policy,
                repo=repo,
                environment=environment,
                commit_input=commit_input,
                repo_dir=repo_dir,
                source_paths=source_paths,
                uploaded_sources=uploaded,
                deadline=deadline,
            )
        finally:
            os.close(repo_dir.fd)


def _analyze_authorized(
    *,
    payload: dict,
    policy: AccessPolicy,
    repo: str,
    environment: str,
    commit_input: Optional[str],
    repo_dir,
    source_paths: Optional[Dict[str, str]] = None,
    uploaded_sources: Optional[Dict[str, str]] = None,
    deadline: Optional[Deadline] = None,
) -> dict:
    """جسم التحليل بعد تفويض المسارات. repo_dir=None يعني أدلة ملفات بس."""
    git = None
    if repo_dir is not None:
        try:
            git = GitCollector(repo_dir)
        except GitCollectorError:
            raise AnalysisRequestError(
                "The repository path is not a readable Git repository."
            ) from None

    sources: Dict[str, str] = {}
    if git is not None and not payload.get("no_diff", False):
        try:
            sources["git_diff"] = git.collect_diff(commit=commit_input, deadline=deadline)
        except GitRefValidationError as exc:
            raise AnalysisRequestError(str(exc)) from exc
        except GitCollectorError:
            # A repository may have no commit yet; other real files can still be used.
            pass

    if source_paths is None:
        source_paths = {field: resolve_path_field(payload, field)
                        for field, _ in SOURCE_FIELDS}
    uploaded_sources = uploaded_sources or {}
    for field, source_name in SOURCE_FIELDS:
        if field in uploaded_sources:
            # In-memory upload: same standing as path-read text, same
            # extractors, same redaction. Nothing was written to disk.
            sources[source_name] = uploaded_sources[field]
            continue
        raw_path = source_paths.get(field, "")
        if not raw_path:
            continue
        sources[source_name] = _read_source(policy, raw_path)

    if not sources:
        raise AnalysisRequestError(
            "No incident data collected. Provide a real Git repository path "
            "or evidence files by path or upload (traceback, logs, "
            "Kubernetes pod/events)."
        )

    if git is None:
        commit_sha = None
        branch = None
    else:
        try:
            commit_sha = commit_input or git.resolve_commit_sha(deadline=deadline)
        except GitCollectorError:
            commit_sha = "unknown"
        try:
            branch = git.resolve_branch()
        except GitCollectorError:
            branch = "unknown"

    pipeline = AnalysisPipeline.from_config_files(RULES_CONFIG, TAXONOMY)
    started = time.perf_counter()
    try:
        result = pipeline.run(
            PipelineInput(analysis_id=_analysis_id(), sources=sources),
            deadline=deadline,
        )
    except Exception:
        _record_metrics(None, sources, environment,
                        (time.perf_counter() - started) * 1000)
        raise
    # Before the LLM step, mirroring the CLI hook: an LLM failure still
    # counts as the deterministic outcome.
    _record_metrics(result, sources, environment,
                    (time.perf_counter() - started) * 1000)
    selected = result.selected
    deterministic = {
        "analysis_id": result.analysis_id,
        "environment": environment,
        "commit_sha": commit_sha,
        "branch": branch,
        "repository": resolve_text_field(payload, "full_name")
        or (Path(repo).name if repo else None),
        "root_cause": selected.label if selected else None,
        "confidence": pipeline.compute_confidence(selected.score) if selected else None,
        # Wave 3 alignment: confidence is a rule weight, not a probability.
        "confidence_kind": "rule_weight" if selected else None,
        "severity": (
            pipeline.resolve_severity(
                selected.failure_type_id,
                {"environment": environment},
            )
            if selected
            else None
        ),
        # Deterministic fix steps (no patch guidance on the web path);
        # None on abstention. Approval required, never auto-applied.
        "fix_suggestion": suggest_fix(result),
        # Seen-before summary when opt-in incident memory matches;
        # None when off, abstained, or never seen. Never a claim
        # without a recorded match.
        "incident_memory": _incident_memory(result, sources, environment),
        "evidence": result.evidence_list,
        "status": result.decision.status,
        "reason_code": result.decision.reason_code,
        "explanation": result.decision.detail,
        "candidates": [
            {
                "id": hypothesis.id,
                "failure_type_id": hypothesis.failure_type_id,
                "label": hypothesis.label,
                "score": hypothesis.score,
                "score_kind": "rule_weight",
                "status": hypothesis.status,
            }
            for hypothesis in result.hypotheses
        ],
        "evidence_summary": [
            {
                "id": evidence.get("id"),
                "source": evidence.get("source"),
                "polarity": evidence.get("polarity", "supports"),
                "classification_rule_id": evidence.get("classification_rule_id"),
            }
            for evidence in result.evidence_list
        ],
        "extraction_failures": [
            failure.to_dict() for failure in result.decision.extraction_failures
        ],
        "extraction": list(result.extraction),
    }

    if not selected:
        return {
            "deterministic": deterministic,
            "final_rca": None,
            "llm_error": None,
            "llm_error_code": None,
        }

    builder = RCARequestBuilder(
        rule_engine=pipeline._rule_engine,
        scoring_engine=pipeline._scoring_engine,
        taxonomy_index=pipeline._taxonomy_index,
        rules_config=pipeline._rules_config,
    )
    request = builder.build(
        analysis_id=result.analysis_id,
        selected=selected,
        all_hypotheses=result.hypotheses,
        evidence_list=result.evidence_list,
        repository_context=RepositoryContext(
            full_name=deterministic["repository"] or "unknown",
            branch=branch or "unknown",
            commit_sha=commit_sha or "unknown",
            environment=environment,
        ),
        diff_source=sources.get("git_diff"),
        log_source=(
            sources.get("traceback")
            or sources.get("ci_log")
            or sources.get("docker_output")
        ),
    )

    # القرار الحتمي مكتمل بغض النظر عن طبقة الشرح: غياب مزود الموديل ليس
    # فشلًا للتحليل، فيُعاد القرار مع سبب واضح بدل رمي خطأ 400 يضيّع النتيجة.
    llm_error: Optional[str] = None
    llm_error_code: Optional[str] = None
    final_rca: Optional[dict] = None
    try:
        timeout_seconds = LLM_TIMEOUT_SECONDS
        if deadline is not None:
            timeout_seconds = deadline.timeout_for("llm", LLM_TIMEOUT_SECONDS)
        final_rca = LLMAnalysisService(
            OpenAICompatibleLLMClient(timeout_seconds=timeout_seconds)
        ).generate_validated(request)
    except DeadlineExceeded as exc:
        # الميزانية خلصت قبل ما طبقة الشرح ترجع؛ القرار الحتمي موجود بالفعل.
        llm_error, llm_error_code = str(exc), "LLM_TIMEOUT"
    except Cancelled as exc:
        llm_error, llm_error_code = str(exc), "LLM_TIMEOUT"
    except LLMOutputError as exc:
        llm_error, llm_error_code = str(exc), "LLM_OUTPUT_INVALID"
    except FinalRCAValidationError as exc:
        llm_error, llm_error_code = str(exc), "LLM_OUTPUT_REJECTED"
    except LLMClientError as exc:
        llm_error, llm_error_code = str(exc), "LLM_CLIENT_ERROR"
    except Exception as exc:  # noqa: BLE001 - القرار الحتمي محفوظ مهما حصل
        LOG.exception("llm layer failed: %s", type(exc).__name__)
        llm_error, llm_error_code = type(exc).__name__, "LLM_UNEXPECTED_ERROR"

    return {
        "deterministic": deterministic,
        "final_rca": final_rca,
        "llm_error": llm_error,
        "llm_error_code": llm_error_code,
    }


class AutoRCAHandler(BaseHTTPRequestHandler):
    server_version = f"AutoRCAWeb/{__version__}"
    sys_version = ""
    settings: WebSettings = load_settings()
    limiter: RateLimiter = RateLimiter()
    concurrency: threading.BoundedSemaphore = threading.BoundedSemaphore(MAX_CONCURRENT_ANALYSES)

    # حالة دورة الحياة: الإيقاف بيبدأ بمنع الطلبات الجديدة، والطلبات
    # اللي بدأت بتكمل لحد ما تخلص أو تنتهي مدة التصفية.
    shutting_down = threading.Event()
    cancel_requested = threading.Event()
    active_lock = threading.Lock()
    active_requests = 0
    drained = threading.Event()

    @classmethod
    def _enter_active(cls) -> None:
        with cls.active_lock:
            cls.active_requests += 1
            cls.drained.clear()

    @classmethod
    def _leave_active(cls) -> None:
        with cls.active_lock:
            cls.active_requests -= 1
            if cls.active_requests <= 0:
                cls.active_requests = 0
                cls.drained.set()

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------

    drained.set()

    def version_string(self) -> str:
        """هيدر Server ثابت — مفيش إصدار Python ولا تفاصيل بناء."""
        return self.server_version

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/history" or path.startswith("/api/history/"):
            self._handle_history(path)
        elif path == "/api/report":
            self._handle_report()
        elif path == "/api/github/runs":
            self._handle_github_runs()
        elif path == "/":
            self._serve_static("index.html")
        elif path in {"/app.js", "/styles.css"}:
            self._serve_static(path.lstrip("/"))
        elif path == "/favicon.ico":
            self.send_response(204)
            self._security_headers()
            self.end_headers()
        else:
            self._send_json({"error": "Not found"}, 404)

    def _handle_history(self, path: str) -> None:
        """Token-gated history reads. Same check order as analyze:
        Host (421), Origin (403), auth (401), rate limit (429)."""
        if not self._host_allowed():
            self._send_json({"error": "Unexpected Host header."}, 421)
            return
        if not self._origin_allowed():
            self._send_json(
                {"error": "Cross-origin requests are not allowed."}, 403
            )
            return
        settings = self.settings
        if not token_matches(self._provided_token(), settings):
            self._send_json(
                {"error": "This server requires an access token. Open the URL printed at startup, or paste the token from the token file."},
                401,
                extra_headers={"WWW-Authenticate": 'Bearer realm="AutoRCA"'},
            )
            return
        allowed, retry_after = self.limiter.hit(
            f"history:{self.client_address[0] if self.client_address else 'unknown'}",
            settings.rate_limit,
            settings.rate_window_seconds,
        )
        if not allowed:
            self._send_json(
                {"error": "Too many requests from this client. Wait a moment and try again."},
                429,
                extra_headers={"Retry-After": str(int(retry_after) + 1)},
            )
            return
        if settings.history_dir is None:
            self._send_json(
                {"error": "History is not enabled on this server."}, 404
            )
            return
        store = HistoryStore(settings.history_dir)
        try:
            if path == "/api/history":
                records = store.list_records()
                self._send_json(
                    redact_structure(
                        {"history_enabled": True, "records": records}
                    ),
                    200,
                )
                return
            record_id = path[len("/api/history/"):]
            record = (
                store.get_record(record_id)
                if is_valid_history_id(record_id)
                else None
            )
            if record is None:
                self._send_json({"error": "History record not found."}, 404)
                return
            self._send_json(
                redact_structure({"history_enabled": True, "record": record}),
                200,
            )
        except HistoryError as exc:
            LOG.warning("history read failed type=%s", type(exc).__name__)
            self._send_json({"error": "History could not be read."}, 500)

    def _handle_report(self) -> None:
        """Token-gated diagnosis-metrics summary. Same check order as
        history: Host (421), Origin (403), auth (401), rate (429).
        Aggregate counts only; no raw evidence exists in metrics."""
        if not self._host_allowed():
            self._send_json({"error": "Unexpected Host header."}, 421)
            return
        if not self._origin_allowed():
            self._send_json(
                {"error": "Cross-origin requests are not allowed."}, 403
            )
            return
        settings = self.settings
        if not token_matches(self._provided_token(), settings):
            self._send_json(
                {"error": "This server requires an access token. Open the URL printed at startup, or paste the token from the token file."},
                401,
                extra_headers={"WWW-Authenticate": 'Bearer <redacted>"AutoRCA"'},
            )
            return
        allowed, retry_after = self.limiter.hit(
            f"report:{self.client_address[0] if self.client_address else 'unknown'}",
            settings.rate_limit,
            settings.rate_window_seconds,
        )
        if not allowed:
            self._send_json(
                {"error": "Too many requests from this client. Wait a moment and try again."},
                429,
                extra_headers={"Retry-After": str(int(retry_after) + 1)},
            )
            return
        from reporting.metrics import (
            MetricsError, MetricsStore, aggregate,
            baseline_minutes_from_env, metrics_dir_from_env,
        )

        try:
            directory = metrics_dir_from_env()
        except MetricsError:
            directory = None
        if directory is None:
            self._send_json(
                {"error": "Diagnosis metrics are not enabled on this server."},
                404,
            )
            return
        try:
            records = MetricsStore(directory).list_records()
            baseline = baseline_minutes_from_env()
            report = aggregate(records, baseline_minutes=baseline)
        except Exception as exc:  # noqa: BLE001 - summary must not leak paths
            LOG.warning("report read failed type=%s", type(exc).__name__)
            self._send_json({"error": "Diagnosis report could not be read."}, 500)
            return
        self._send_json(
            redact_structure({"metrics_enabled": True, "report": report}),
            200,
        )

    def _github_gate(self, bucket: str) -> bool:
        """Host/Origin/auth/rate checks, same order as history/report."""
        if not self._host_allowed():
            self._send_json({"error": "Unexpected Host header."}, 421)
            return False
        if not self._origin_allowed():
            self._send_json(
                {"error": "Cross-origin requests are not allowed."}, 403)
            return False
        if not token_matches(self._provided_token(), self.settings):
            self._send_json(
                {"error": "This server requires an access token. Open the URL printed at startup, or paste the token from the token file."},
                401,
                extra_headers={"WWW-Authenticate": 'Bearer <redacted>"AutoRCA"'},
            )
            return False
        allowed, retry_after = self.limiter.hit(
            f"{bucket}:{self.client_address[0] if self.client_address else 'unknown'}",
            self.settings.rate_limit, self.settings.rate_window_seconds)
        if not allowed:
            self._send_json(
                {"error": "Too many requests from this client. Wait a moment and try again."},
                429, extra_headers={"Retry-After": str(int(retry_after) + 1)})
            return False
        return True

    def _handle_github_runs(self) -> None:
        """Recent failed runs for owner/repo via the user's gh CLI.
        Read-only; no token is read, stored, or accepted from the UI."""
        if not self._github_gate("github-runs"):
            return
        from collectors.ci_collect import list_failed_runs, validate_repo
        query = parse_qs(urlparse(self.path).query)
        try:
            repo = validate_repo((query.get("repo") or [""])[0])
        except ValueError:
            self._send_json({"error": "repo must look like owner/name."}, 400)
            return
        try:
            runs = list_failed_runs(repo, timeout=30)
        except FileNotFoundError:
            self._send_json({"error": "gh is not installed on this server; install GitHub CLI and run gh auth login."}, 502)
            return
        except Exception as exc:  # noqa: BLE001 - never leak paths/stderr raw
            LOG.warning("github runs failed type=%s", type(exc).__name__)
            self._send_json({"error": "Could not list runs with gh. Check gh is logged in and the repository exists."}, 502)
            return
        self._send_json(redact_structure({"repo": repo, "runs": runs}), 200)

    def _handle_github_diagnose(self, length: int) -> None:
        """Diagnose one run: {url} or {repo, run_id}. Log stays in memory."""
        from collectors.ci_collect import (
            collect_log_text, parse_run_url, validate_repo, validate_run_id,
        )
        try:
            self.connection.settimeout(READ_TIMEOUT_SECONDS)
            raw = self.rfile.read(length) if length else b""
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:  # noqa: BLE001
            self._send_json({"error": "Request body must be JSON."}, 400)
            return
        if not isinstance(payload, dict):
            self._send_json({"error": "Request body must be a JSON object."}, 400)
            return
        try:
            if payload.get("url"):
                repo, run_id = parse_run_url(payload["url"])
            else:
                repo = validate_repo(payload.get("repo"))
                run_id = validate_run_id(payload.get("run_id"))
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
            return
        environment = payload.get("environment") or "production"
        if environment not in {"local", "staging", "production"}:
            self._send_json({"error": "Environment must be local, staging, or production."}, 400)
            return
        try:
            conclusion, log_text = collect_log_text(
                repo, run_id, timeout=REQUEST_BUDGET_SECONDS)
        except FileNotFoundError:
            self._send_json({"error": "gh is not installed on this server; install GitHub CLI and run gh auth login."}, 502)
            return
        except Exception as exc:  # noqa: BLE001
            LOG.warning("github collect failed type=%s", type(exc).__name__)
            self._send_json({"error": "Could not collect this run with gh. Check gh is logged in and the run exists."}, 502)
            return
        if conclusion == "success" or not log_text.strip():
            self._send_json({
                "github": {"repo": repo, "run_id": run_id,
                           "conclusion": conclusion},
                "message": "This run succeeded; there is no failure to diagnose.",
            }, 200)
            return
        try:
            result = analyze_incident(
                {"repo": "", "environment": environment,
                 "full_name": repo, "no_diff": True},
                self.settings, uploads={"ci_log": log_text})
        except AnalysisRequestError as exc:
            self._send_json({"error": str(exc)}, 400)
            return
        except Exception as exc:  # noqa: BLE001
            LOG.warning("github diagnose failed type=%s", type(exc).__name__)
            self._send_json({"error": "Diagnosis could not run."}, 500)
            return
        result["github"] = {"repo": repo, "run_id": run_id,
                            "conclusion": conclusion}
        self._send_json(redact_structure(result), 200)


    def _handle_auto_analyze(self, length: int) -> None:
        """Auto mode: collect every available source, then diagnose once."""
        from collectors.auto_collect import collect_auto
        from collectors.ci_collect import validate_repo
        try:
            self.connection.settimeout(READ_TIMEOUT_SECONDS)
            raw = self.rfile.read(length) if length else b""
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            self._send_json({"error": "Request body must be JSON."}, 400)
            return
        if not isinstance(payload, dict):
            self._send_json({"error": "Request body must be a JSON object."}, 400)
            return
        target = payload.get("target")
        if not isinstance(target, str) or not target.strip() or len(target) > 512:
            self._send_json({"error": "Enter a local repository path or owner/repository."}, 400)
            return
        target = target.strip()
        environment = payload.get("environment") or "local"
        if environment not in {"local", "staging", "production"}:
            self._send_json({"error": "Environment must be local, staging, or production."}, 400)
            return
        github_repo, local_repo = None, None
        if target.startswith(("~", "/", ".")):
            expanded = expand_user_path(target)
            try:
                os.close(_request_policy(self.settings).open_dir(expanded).fd)
                local_repo = expanded
            except Exception:
                self._send_json({"error": "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."}, 400)
                return
        else:
            try:
                github_repo = validate_repo(target)
            except ValueError:
                self._send_json({"error": "Target must be a local path or owner/repository."}, 400)
                return
        candidates = []
        sources, statuses = collect_auto(
            github_repo=github_repo, local_repo=local_repo,
            github_candidates=candidates)
        if not sources:
            self._send_json({"auto_sources": statuses,
                             "message": "No evidence could be collected automatically. See each source status, or use the manual fields below."}, 200)
            return
        payload_base = {"repo": local_repo or "", "environment": environment,
                        "full_name": github_repo or "",
                        "no_diff": not local_repo}
        try:
            result = analyze_incident(payload_base, self.settings,
                                      uploads=sources)
            run_outcomes = []
            decision = result.get("deterministic") or {}
            if candidates:
                run_outcomes.append({
                    "run_id": candidates[0]["run_id"],
                    "outcome": decision.get("status") or "unknown",
                    "reason_code": decision.get("reason_code")})
            # Abstained on the latest run: try older failed runs (bounded)
            # until one is diagnosable, reporting every outcome honestly.
            for candidate in candidates[1:]:
                if decision.get("status") == "diagnosed":
                    break
                trial_sources = dict(sources)
                trial_sources["ci_log"] = candidate["log"]
                trial = analyze_incident(payload_base, self.settings,
                                         uploads=trial_sources)
                trial_decision = trial.get("deterministic") or {}
                run_outcomes.append({
                    "run_id": candidate["run_id"],
                    "outcome": trial_decision.get("status") or "unknown",
                    "reason_code": trial_decision.get("reason_code")})
                if trial_decision.get("status") == "diagnosed":
                    result, decision = trial, trial_decision
            if run_outcomes:
                result["auto_github_runs"] = run_outcomes
                if decision.get("status") != "diagnosed":
                    result["auto_message"] = (
                        f"Checked {len(run_outcomes)} recent failed "
                        "GitHub run(s); none was diagnosable from its "
                        "evidence. Each run outcome is listed below.")
                elif len(run_outcomes) > 1:
                    result["auto_message"] = (
                        "The latest failed run was not diagnosable; "
                        f"run {run_outcomes[-1]['run_id']} was.")
        except AnalysisRequestError as exc:
            self._send_json({"error": str(exc)}, 400)
            return
        except Exception as exc:
            LOG.warning("auto analyze failed type=%s", type(exc).__name__)
            self._send_json({"error": "Diagnosis could not run."}, 500)
            return
        result["auto_sources"] = statuses
        self._send_json(redact_structure(result), 200)

    def do_POST(self) -> None:
        if urlparse(self.path).path not in {"/api/analyze", "/api/github/diagnose", "/api/auto-analyze"}:
            self._send_json({"error": "Not found"}, 404)
            return

        # فحص الطلب قبل قراءة الجسم: Host، Origin، Content-Type.
        if not self._host_allowed():
            self._send_json({"error": "Unexpected Host header."}, 421)
            return
        if not self._origin_allowed():
            self._send_json({"error": "Cross-origin requests are not allowed."}, 403)
            return
        content_kind = self._content_type_kind()
        if content_kind is None:
            self._send_json(
                {"error": "Content-Type must be application/json or "
                          "multipart/form-data."},
                415,
            )
            return
        boundary = (
            _multipart_boundary(self.headers.get("Content-Type") or "")
            if content_kind == "multipart" else None
        )
        if content_kind == "multipart" and boundary is None:
            self._send_json(
                {"error": "Multipart requests need a valid boundary."}, 415
            )
            return

        settings = self.settings

        # المصادقة قبل الـrate limit: طلب بتوكن غلط ما بيستهلكش حصة العميل.
        if not token_matches(self._provided_token(), settings):
            self._send_json(
                {"error": "This server requires an access token. Open the URL printed at startup, or paste the token from the token file."},
                401,
                extra_headers={"WWW-Authenticate": 'Bearer realm="AutoRCA"'},
            )
            return

        allowed, retry_after = self.limiter.hit(
            self._client_key(), settings.rate_limit, settings.rate_window_seconds
        )
        if not allowed:
            self._send_json(
                {"error": "Too many analyses from this client. Wait a moment and try again."},
                429,
                extra_headers={"Retry-After": str(int(retry_after) + 1)},
            )
            return

        # A lying or ambiguous length is refused, never guessed at:
        # duplicate Content-Length or any Transfer-Encoding (chunked
        # included) does not reach the body read.
        if self.headers.get("Transfer-Encoding") is not None:
            self._send_json({"error": "Transfer-Encoding is not accepted."}, 400)
            return
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) > 1:
            self._send_json({"error": "Duplicate Content-Length is not accepted."}, 400)
            return
        try:
            length = int(lengths[0]) if lengths else 0
        except ValueError:
            length = -1
        if length < 0 or (content_kind == "multipart" and length == 0):
            self._send_json({"error": "A valid Content-Length is required."}, 400)
            return
        request_cap = (
            MAX_UPLOAD_TOTAL_BYTES if content_kind == "multipart"
            else MAX_REQUEST_BYTES
        )
        if length > request_cap:
            self._send_json({"error": "Request is too large."}, 413)
            return
        if urlparse(self.path).path in {"/api/github/diagnose", "/api/auto-analyze"}:
            if content_kind != "json":
                self._send_json({"error": "Content-Type must be application/json."}, 415)
                return
            if not self.concurrency.acquire(blocking=False):
                self._send_json({"error": "The server is already running the maximum number of analyses. Try again shortly."}, 503, extra_headers={"Retry-After": "5"})
                return
            self._enter_active()
            try:
                if urlparse(self.path).path == "/api/auto-analyze":
                    self._handle_auto_analyze(length)
                else:
                    self._handle_github_diagnose(length)
            finally:
                self._leave_active()
                self.concurrency.release()
            return

        # الطلبات الجديدة بترفض 503 من listener لسه مفتوح، مع Retry-After
        # عشان العميل يعرف إن ده إيقاف مؤقت مش عطل.
        if self.shutting_down.is_set():
            # الرفض لازم يكون مقروء: لو الجسم فضل في الـsocket، الإغلاق بيتحول
            # لـRST والعميل بيشوف خطأ شبكة بدل 503 + Retry-After. والاتصال
            # بيتقفل دايمًا بعد الرفض: الخادم بيتوقف، فمفيش إعادة استخدام.
            consumed = self._discard_body()
            self.close_connection = True
            self._send_json(
                {"error": "The server is shutting down and is not accepting new analyses."},
                503,
                extra_headers={"Retry-After": "1", "Connection": "close"},
            )
            if not consumed:
                LOG.info("shutdown refusal closed the connection with an unread body")
            return

        if not self.concurrency.acquire(blocking=False):
            self._send_json(
                {"error": "The server is already running the maximum number of analyses. Try again shortly."},
                503,
                extra_headers={"Retry-After": "5"},
            )
            return
        self._enter_active()
        try:
            self._handle_analysis(length, content_kind, boundary)
        finally:
            self._leave_active()
            self.concurrency.release()

    def _discard_body(self) -> bool:
        """
        يقرأ ويتجاهل جسم الطلب المرفوض، عشان الرد يوصل فعلًا (جسم غير مقروء
        بيخلّي الإغلاق RST، فالعميل يشوف خطأ شبكة بدل 503 + Retry-After).

        بيرجّع True لو الجسم اتقرأ بالكامل. لو لأ، الاتصال ما ينفعش يتعاد
        استخدامه، والـ503 بيتقال مع Connection: close.
        """
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            return False
        if length <= 0:
            return True
        if length > MAX_REQUEST_BYTES:
            return False
        try:
            self.connection.settimeout(READ_TIMEOUT_SECONDS)
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    return False
                remaining -= len(chunk)
        except (OSError, socket.timeout, TimeoutError):
            return False
        return True

    def _handle_analysis(
        self, length: int, content_kind: str = "json",
        boundary: Optional[bytes] = None,
    ) -> None:
        deadline = Deadline.start(REQUEST_BUDGET_SECONDS, cancel_event=self.cancel_requested)
        request_cap = (
            MAX_UPLOAD_TOTAL_BYTES if content_kind == "multipart"
            else MAX_REQUEST_BYTES
        )
        try:
            self.connection.settimeout(READ_TIMEOUT_SECONDS)
            # Capped while reading: chunks accumulate only up to the
            # declared length, which was already checked against the cap.
            # A body shorter than declared is incomplete, never padded.
            chunks = []
            received = 0
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    self._send_json(
                        {"error": "The request body was incomplete."}, 400
                    )
                    return
                chunks.append(chunk)
                received += len(chunk)
                remaining -= len(chunk)
                if received > request_cap:
                    self._send_json({"error": "Request is too large."}, 413)
                    return
            body = b"".join(chunks) if chunks else b"{}"
        except (socket.timeout, TimeoutError):
            self._send_json({"error": "The request body was not received in time."}, 408)
            return
        except OSError:
            self._send_json({"error": "The request body could not be read."}, 400)
            return

        try:
            if content_kind == "multipart":
                payload, uploads = parse_multipart_form(
                    body, boundary or b"", self.settings.max_file_bytes
                )
                result = analyze_incident(
                    payload, self.settings, deadline=deadline, uploads=uploads
                )
            else:
                payload = json.loads(body or b"{}")
                if not isinstance(payload, dict):
                    raise AnalysisRequestError("The request body must be a JSON object.")
                result = analyze_incident(payload, self.settings, deadline=deadline)
            # الامتناع تحليل ناجح (200). فشل التحليل نفسه (استخلاص ما اكتملش)
            # هو الحالة الوحيدة اللي بتاخد 5xx من مسار التحليل. و504 محجوز
            # لحالة واحدة: الميزانية خلصت قبل ما القرار الحتمي يتكوّن.
            deterministic = result.get("deterministic") or {}
            status = 200
            if deterministic.get("status") == "analysis_failed":
                status = (
                    504
                    if deterministic.get("reason_code") == "DEADLINE_EXCEEDED"
                    else 500
                )
            self._send_json(result, status)
        except AccessDenied as exc:
            # رسالة موحدة واحدة، والسبب الداخلي في السجل فقط مع معرّف حادثة.
            incident = _incident_id()
            LOG.warning("access denied incident=%s reason=%s", incident, _strip_paths(exc.reason))
            self._send_json({"error": str(exc)}, 400)
        except ResourceTooLarge as exc:
            incident = _incident_id()
            LOG.warning("file too large incident=%s reason=%s", incident, _strip_paths(exc.reason))
            self._send_json({"error": str(exc)}, 413)
        except FileCollectorError:
            self._send_json({"error": "The source file is empty."}, 400)
        except (json.JSONDecodeError, AnalysisRequestError) as exc:
            self._send_json({"error": redact_text(str(exc))}, 400)
        except Exception as exc:  # noqa: BLE001 - the UI needs one clear message
            # التفاصيل للسجل بعد شيل المسارات، والعميل بياخد رسالة واحدة
            # ومعرّف حادثة بيربطها بالسطر ده. مفيش traceback في السجل: الـ
            # traceback بيحمل مسارات ملفات الكود.
            incident = _incident_id()
            LOG.error(
                "analysis failed incident=%s type=%s detail=%s",
                incident,
                type(exc).__name__,
                _strip_paths(str(exc)),
            )
            self._send_json({"error": "Analysis failed.", "incident": incident}, 500)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _client_key(self) -> str:
        return f"analyze:{self.client_address[0] if self.client_address else 'unknown'}"

    def _provided_token(self) -> Optional[str]:
        header = self.headers.get("Authorization") or ""
        if header.lower().startswith("bearer "):
            return header[7:].strip() or None
        custom = (self.headers.get("X-AutoRCA-Token") or "").strip()
        return custom or None

    def _host_allowed(self) -> bool:
        host_header = self.headers.get("Host")
        if not host_header:
            return False
        name = _host_name(host_header).lower()
        allowed = set(LOOPBACK_HOSTS) | {self.settings.host.lower()}
        return name in allowed

    def _origin_allowed(self) -> bool:
        """Origin، لو موجود، لازم يطابق نفس الـHost. غيابه يعني عميل غير متصفح."""
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        if origin.strip().lower() == "null":
            return False
        parsed = urlparse(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return False
        host_header = (self.headers.get("Host") or "").strip().lower()
        origin_netloc = parsed.netloc.lower()
        if origin_netloc == host_header:
            return True
        return origin_netloc == _host_name(host_header).lower()

    def _content_type_allowed(self) -> bool:
        return self._content_type_kind() is not None

    def _content_type_kind(self) -> Optional[str]:
        raw = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if raw == "application/json":
            return "json"
        if raw == "multipart/form-data":
            return "multipart"
        return None

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' "
            "https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'",
        )

    def _serve_static(self, name: str) -> None:
        """ملفات الواجهة بتتقرأ من نفس طبقة الوصول، مش بـopen مباشر."""
        try:
            policy = _static_policy()
        except ValueError:
            self._send_json({"error": "Not found"}, 404)
            return

        target = str(STATIC_ROOT / name)
        try:
            authorized = policy.open_text(target)
        except (AccessDenied, ResourceTooLarge):
            self._send_json({"error": "Not found"}, 404)
            return
        try:
            content = authorized.content.encode("utf-8")
        finally:
            os.close(authorized.fd)

        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(str(STATIC_ROOT / name))[0] or "text/plain")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self._security_headers()
        self.end_headers()
        self.wfile.write(content)

    def _send_json(self, value: dict, status: int, extra_headers: Optional[dict] = None) -> None:
        content = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        for key, header_value in (extra_headers or {}).items():
            self.send_header(key, header_value)
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format: str, *args) -> None:
        """
        سطر سجل واحد عبر `logging` (عشان يمر على فلتر التنقية)، وبلا query
        string: التوكن ممنوع يوصل للسجل حتى لو اتبعت في الـURL.
        """
        line = _QUERY_STRING_RE.sub("", format % args)
        client = self.client_address[0] if self.client_address else "-"
        LOG.info("%s - %s", client, line)


class ShutdownLifecycle:
    """
    سياسة التصفية عند الإيقاف، معزولة عن main() عشان تتختبر بإشارات حقيقية
    وعملية حقيقية بدل ما تكون closure جوّه main().

    - begin(): الـlistener بيفضل مفتوح، والطلبات الجديدة بتاخد 503 + Retry-After.
    - _drain(): بيستنى الطلبات الجارية لحد `grace_seconds`، وبعدها بيفعّل
      الإلغاء ويقفل الحلقة.
    - expedite(): إشارة تانية — إلغاء فوري وخروج غير صفري، بدون ادعاء تصفية.
    كل مرحلة بتطبع سطر `[shutdown] key=value ...` واحد، وهو تقرير الإيقاف.
    """

    REPORT_PREFIX = "[shutdown]"
    _FIELDS = (
        "phase",
        "signal",
        "drained",
        "active",
        "cancel",
        "subprocesses",
        "n",
        "failures",
        "llm_socket",
        "exit_code",
    )

    def __init__(
        self,
        server,
        *,
        handler=AutoRCAHandler,
        grace_seconds: float = SHUTDOWN_GRACE_SECONDS,
        stream=None,
    ) -> None:
        self._server = server
        self._handler = handler
        self._grace_seconds = grace_seconds
        self._stream = stream if stream is not None else sys.stdout
        self._signum = None
        self._drain_thread = None
        self.drain_expired = False
        self.expedited = False
        self._close_thread = None

    # -- signals ---------------------------------------------------------
    def install(self) -> Dict[int, object]:
        previous: Dict[int, object] = {}
        for signum in (signal.SIGTERM, signal.SIGINT):
            try:
                previous[signum] = signal.signal(signum, self.handle_signal)
            except (ValueError, OSError):
                previous[signum] = None
        return previous

    def handle_signal(self, signum, frame) -> None:
        if self._handler.shutting_down.is_set():
            self.expedite(signum)
            return
        self.begin(signum)

    # -- phases ----------------------------------------------------------
    def begin(self, signum) -> None:
        self._signum = signum
        self._handler.shutting_down.set()
        LOG.info("shutdown requested signal=%s", signum)
        self._report(
            phase="begin",
            signal=signum,
            subprocesses="tracked",
            n=live_subprocess_count(),
            exit_code="pending",
        )
        self._drain_thread = threading.Thread(
            target=self._drain, name="autorca-drain", daemon=True
        )
        self._drain_thread.start()

    def _drain(self) -> None:
        # الـlistener لسه مفتوح هنا: الرفض 503 بيتم تقديمه فعلًا.
        drained = self._handler.drained.wait(self._grace_seconds)
        active = self._handler.active_requests
        if drained:
            # A clean drain kills nothing. The registry should be empty;
            # if it is not, the report says so instead of claiming none.
            live = live_subprocess_count()
            subprocess_fields = (
                {"subprocesses": "none", "n": 0}
                if live == 0
                else {"subprocesses": "still_running", "n": live}
            )
        else:
            self.drain_expired = True
            LOG.warning(
                "shutdown grace expired with %d active request(s); cancelling", active
            )
            self._handler.cancel_requested.set()
            subprocess_fields = self._terminate_subprocesses()
        self._report(
            phase="drain",
            signal=self._signum,
            drained=drained,
            active=active,
            cancel=self._handler.cancel_requested.is_set(),
            exit_code="0" if drained else "1",
            **subprocess_fields,
        )
        self._server.shutdown()

    @staticmethod
    def _terminate_subprocesses() -> dict:
        """Verified termination result as report fields. Never a claim
        the operating system did not prove."""
        terminated, failures = terminate_all_subprocesses()
        if failures:
            return {
                "subprocesses": "termination_failed",
                "n": terminated,
                "failures": failures,
            }
        return {"subprocesses": "terminated", "n": terminated}

    def expedite(self, signum) -> None:
        """
        إشارة تانية: إلغاء فوري وخروج 1. تقرير الـexpedited بيقول
        `subprocesses=pending` لأن الإنهاء المتحقق منه بيحصل في thread
        الإغلاق، وتقرير الـclosed هو اللي بيحمل النتيجة المثبتة.
        والـsocket بتاع الـLLM ما بيتدعاش إنه اتلغى (TD-009).
        """
        self._handler.cancel_requested.set()
        self.expedited = True
        LOG.warning("second shutdown signal=%s; expediting the shutdown", signum)
        self._report(
            phase="expedited",
            signal=signum,
            drained=False,
            active=self._handler.active_requests,
            cancel=True,
            subprocesses="pending",
            n=live_subprocess_count(),
            exit_code="1",
        )
        # مفيش خروج قسري هنا: الإغلاق بيتم فعلًا في thread تاني (shutdown() من
        # داخل الـhandler بيعمل deadlock)، وmain() بيرجع 1 بعد ما الحلقة تقف.
        self._close_thread = threading.Thread(
            target=self._close, name="autorca-close", daemon=True
        )
        self._close_thread.start()

    def wait_closed(self, timeout: float = 10.0) -> None:
        """
        بيستنى مسار الإغلاق يخلص (لو اشتغل) قبل ما main() يرجع: من غير كده
        الخروج بيقفل الـthread قبل ما server_close() والتقرير يتموا.
        """
        thread = self._close_thread
        if thread is not None:
            thread.join(timeout)

    def _close(self) -> None:
        """مسار الإغلاق الفعلي: بينهي العمليات الفرعية المسجلة بإنهاء
        متحقق منه، بيوقف الحلقة ويقفل الـlistener، وبعدها بيقول النتيجة
        المثبتة. الخروج يفضل 1 مهما كانت نتيجة التنظيف."""
        subprocess_fields = self._terminate_subprocesses()
        self._server.shutdown()
        self._server.server_close()
        self._report(
            phase="closed",
            signal=self._signum,
            drained=False,
            active=self._handler.active_requests,
            cancel=self._handler.cancel_requested.is_set(),
            exit_code="1",
            **subprocess_fields,
        )

    # -- report ----------------------------------------------------------
    def _report(self, **fields) -> None:
        # No default subprocess claim: every phase states what it proved.
        values = {"llm_socket": "not_claimed"}
        values.update(fields)
        body = " ".join(
            f"{key}={_report_value(values[key])}" for key in self._FIELDS if key in values
        )
        print(f"{self.REPORT_PREFIX} {body}", file=self._stream, flush=True)


def _report_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def main() -> int:
    # أي سجل يكتب من هنا ورايح بيتنقى قبل ما يوصل لأي output.
    install_log_filter()

    try:
        platform_name = ensure_supported_platform()
    except PlatformUnsupported as exc:
        print(f"[error] {exc}", file=sys.stderr)
        # 3 = منصة غير مدعومة، منفصل عن 2 = امتناع.
        return 3

    try:
        settings = load_settings()
    except AnalysisRequestError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2

    if not settings.is_loopback and settings.token is None:
        print(
            "[error] Refusing to listen on a non-local address without AUTORCA_WEB_TOKEN. "
            "Set a token, or keep AUTORCA_WEB_HOST=127.0.0.1.",
            file=sys.stderr,
        )
        return 2
    if not settings.is_loopback and not settings.allowed_roots:
        print(
            "[error] Refusing to listen on a non-local address without AUTORCA_ALLOWED_ROOTS. "
            "List the directories the server may read, separated by ':'.",
            file=sys.stderr,
        )
        return 2
    if not settings.allowed_roots:
        print(
            "[error] Refusing to start without AUTORCA_ALLOWED_ROOTS. "
            "List the directories the server may read, separated by ':'.",
            file=sys.stderr,
        )
        return 2

    try:
        token, token_path = resolve_token()
    except TokenConfigError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2
    settings = replace(settings, token=token)

    # الجذور بتتحقق مرة واحدة عند البدء قبل أي استماع.
    try:
        with AccessPolicy.from_roots(
            [str(root) for root in settings.allowed_roots],
            max_bytes=settings.max_file_bytes,
        ) as startup_policy:
            roots = startup_policy.roots()
    except ValueError:
        print(
            "[error] Every entry in AUTORCA_ALLOWED_ROOTS must be an existing directory.",
            file=sys.stderr,
        )
        return 2

    AutoRCAHandler.settings = settings
    AutoRCAHandler.limiter = RateLimiter()

    port = int(os.environ.get("PORT") or os.environ.get("AUTORCA_WEB_PORT") or "5000")
    # A SIGTERM right after listen() must drain, not kill the process.
    stop_signals = {signal.SIGTERM, signal.SIGINT}
    signal.pthread_sigmask(signal.SIG_BLOCK, stop_signals)
    try:
        server = ThreadingHTTPServer((settings.host, port), AutoRCAHandler)
    except OSError:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, stop_signals)
        print(f"[error] The server could not listen on the requested address.", file=sys.stderr)
        return 2
    lifecycle = ShutdownLifecycle(server)
    previous = lifecycle.install()
    signal.pthread_sigmask(signal.SIG_UNBLOCK, stop_signals)

    print(f"AutoRCA UI listening on http://{settings.host}:{port} (token required)", flush=True)
    print(f"Platform: {platform_name} (Linux is fully supported; macOS is best-effort).", flush=True)
    print(f"Allowed roots: {', '.join(roots)}", flush=True)
    print(f"Max file size: {settings.max_file_bytes} bytes", flush=True)
    if settings.history_dir is not None:
        print(
            f"History: on, redacted summaries only in {settings.history_dir} "
            "(directory 0700, file 0600, last 200 records)",
            flush=True,
        )
    else:
        print(
            "History: off (set AUTORCA_HISTORY_DIR to an absolute path to "
            "store redacted investigation summaries)",
            flush=True,
        )
    if token_path is not None:
        print(f"Web token file: {token_path} (mode 0600; the token itself is never printed)", flush=True)
    print(
        "Open http://{host}:{port}/#t=<token> to sign the page in without typing the token.".format(
            host=settings.host, port=port
        ),
        flush=True,
    )
    # الإيقاف بيتنادى من thread تاني: server.shutdown() من داخل الـhandler
    # بيعمل deadlock. السياسة كلها في ShutdownLifecycle (قابلة للاختبار).
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        # الحلقة خلصت بالفعل (إشارة وصلت قبل تسجيل الـhandler)، فمفيش
        # تصفية محتاجة: بنقفل الـlistener على طول.
        LOG.info("serve_forever interrupted")
    finally:
        # مسار الإغلاق السريع لازم يخلص (server_close + تقريره) قبل الخروج.
        lifecycle.wait_closed()
        AutoRCAHandler.cancel_requested.set()
        server.server_close()
        for signum, handler in previous.items():
            if handler is not None:
                try:
                    signal.signal(signum, handler)
                except (ValueError, OSError):
                    pass
        # الحالة مشتركة على مستوى الclass، فبتترجع لأصلها بعد ما السيرفر
        # يقفل (يهم لو main() اتنادى أكتر من مرة في نفس العملية).
        AutoRCAHandler.shutting_down.clear()
        AutoRCAHandler.cancel_requested.clear()
    # 0 = تصفية نظيفة (أو مفيش طلبات جارية). 1 = المدة خلصت وطلب لسه شغال،
    # أو إشارة تانية عجّلت الإغلاق: مفيش ادعاء إيقاف نظيف.
    return 1 if (lifecycle.drain_expired or lifecycle.expedited) else 0


if __name__ == "__main__":
    sys.exit(main())
