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
from urllib.parse import urlparse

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
    validate_commit_ref,
)
from llm import LLMAnalysisService, LLMClientError, OpenAICompatibleLLMClient
from pipeline import AnalysisPipeline, PipelineInput
from redaction import install_log_filter, redact_structure, redact_text
from rca_request.rca_request_builder import RCARequestBuilder, RepositoryContext

PROJECT_ROOT = Path(__file__).resolve().parent
STATIC_ROOT = PROJECT_ROOT / "web" / "static"
RULES_CONFIG = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_REQUEST_BYTES = 64 * 1024
READ_TIMEOUT_SECONDS = 10
MAX_CONCURRENT_ANALYSES = 8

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


def analyze_incident(payload: dict, settings: Optional[WebSettings] = None) -> dict:
    """
    حد التنقية الخامس: أي رد بيرجع من الـ API بيتنقى قبل ما يتسلسل، حتى لو
    سر وصل من مصدر لم يمر على تنقية المصادر (أو أعاده الموديل في الشرح).
    """
    return redact_structure(_analyze_incident(payload, settings))


def _analyze_incident(payload: dict, settings: Optional[WebSettings] = None) -> dict:
    settings = settings or AutoRCAHandler.settings

    repo = str(payload.get("repo", "")).strip()
    environment = str(payload.get("environment", "")).strip()
    if not repo:
        raise AnalysisRequestError("A real Git repository path is required.")
    if environment not in {"local", "staging", "production"}:
        raise AnalysisRequestError("Environment must be local, staging, or production.")

    # قيمة الـ commit بتتحقق هنا قبل أي استخدام (حتى مع no_diff، لأنها
    # بتظهر في التقرير) — مدخل غير صالح بيرجع 400 برسالة واضحة، مش diff فاضي.
    commit_input = resolve_commit_field(payload)

    with _request_policy(settings) as policy:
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
) -> dict:
    """جسم التحليل بعد ما المستودع بقى دليلًا مفوّضًا. الـfd مملوك للمستدعي."""
    try:
        git = GitCollector(repo_dir)
    except GitCollectorError:
        raise AnalysisRequestError(
            "The repository path is not a readable Git repository."
        ) from None

    sources: Dict[str, str] = {}
    if not payload.get("no_diff", False):
        try:
            sources["git_diff"] = git.collect_diff(commit=commit_input)
        except GitRefValidationError as exc:
            raise AnalysisRequestError(str(exc)) from exc
        except GitCollectorError:
            # A repository may have no commit yet; other real files can still be used.
            pass

    source_fields = (
        ("traceback", "traceback"),
        ("docker_log", "docker_output"),
        ("ci_log", "ci_log"),
    )
    for field, source_name in source_fields:
        raw_path = str(payload.get(field, "")).strip()
        if not raw_path:
            continue
        sources[source_name] = _read_source(policy, raw_path)

    if not sources:
        raise AnalysisRequestError(
            "No incident data collected. Provide a real traceback/log path or allow Git diff collection."
        )

    try:
        commit_sha = commit_input or git.resolve_commit_sha()
    except GitCollectorError:
        commit_sha = "unknown"
    try:
        branch = git.resolve_branch()
    except GitCollectorError:
        branch = "unknown"

    pipeline = AnalysisPipeline.from_config_files(RULES_CONFIG, TAXONOMY)
    result = pipeline.run(PipelineInput(analysis_id=_analysis_id(), sources=sources))
    selected = result.selected
    deterministic = {
        "analysis_id": result.analysis_id,
        "environment": environment,
        "commit_sha": commit_sha,
        "branch": branch,
        "repository": str(payload.get("full_name", "")).strip() or Path(repo).name,
        "root_cause": selected.label if selected else None,
        "confidence": pipeline.compute_confidence(selected.score) if selected else None,
        "severity": (
            pipeline.resolve_severity(
                selected.failure_type_id,
                {"environment": environment},
            )
            if selected
            else None
        ),
        "evidence": result.evidence_list,
    }

    if not selected:
        return {
            "deterministic": deterministic,
            "final_rca": None,
            "llm_error": None,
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
            full_name=deterministic["repository"],
            branch=branch,
            commit_sha=commit_sha,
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
    final_rca: Optional[dict] = None
    try:
        final_rca = LLMAnalysisService(OpenAICompatibleLLMClient()).generate_validated(request)
    except LLMClientError as exc:
        llm_error = str(exc)

    return {"deterministic": deterministic, "final_rca": final_rca, "llm_error": llm_error}


class AutoRCAHandler(BaseHTTPRequestHandler):
    server_version = "AutoRCAWeb/1.2"
    sys_version = ""
    settings: WebSettings = load_settings()
    limiter: RateLimiter = RateLimiter()
    concurrency: threading.BoundedSemaphore = threading.BoundedSemaphore(MAX_CONCURRENT_ANALYSES)

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------

    def version_string(self) -> str:
        """هيدر Server ثابت — مفيش إصدار Python ولا تفاصيل بناء."""
        return self.server_version

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            self._serve_static("index.html")
        elif path in {"/app.js", "/styles.css"}:
            self._serve_static(path.lstrip("/"))
        elif path == "/favicon.ico":
            self.send_response(204)
            self._security_headers()
            self.end_headers()
        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/analyze":
            self._send_json({"error": "Not found"}, 404)
            return

        # فحص الطلب قبل قراءة الجسم: Host، Origin، Content-Type.
        if not self._host_allowed():
            self._send_json({"error": "Unexpected Host header."}, 421)
            return
        if not self._origin_allowed():
            self._send_json({"error": "Cross-origin requests are not allowed."}, 403)
            return
        if not self._content_type_allowed():
            self._send_json({"error": "Content-Type must be application/json."}, 415)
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

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > MAX_REQUEST_BYTES:
            self._send_json({"error": "Request is too large."}, 413)
            return

        if not self.concurrency.acquire(blocking=False):
            self._send_json(
                {"error": "The server is already running the maximum number of analyses. Try again shortly."},
                503,
                extra_headers={"Retry-After": "5"},
            )
            return
        try:
            self._handle_analysis(length)
        finally:
            self.concurrency.release()

    def _handle_analysis(self, length: int) -> None:
        try:
            self.connection.settimeout(READ_TIMEOUT_SECONDS)
            body = self.rfile.read(length) if length else b"{}"
        except (socket.timeout, TimeoutError):
            self._send_json({"error": "The request body was not received in time."}, 408)
            return
        except OSError:
            self._send_json({"error": "The request body could not be read."}, 400)
            return

        try:
            payload = json.loads(body or b"{}")
            if not isinstance(payload, dict):
                raise AnalysisRequestError("The request body must be a JSON object.")
            result = analyze_incident(payload, self.settings)
            self._send_json(result, 200)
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
        raw = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return raw == "application/json"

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


def main() -> int:
    # أي سجل يكتب من هنا ورايح بيتنقى قبل ما يوصل لأي output.
    install_log_filter()

    try:
        platform_name = ensure_supported_platform()
    except PlatformUnsupported as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2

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
    try:
        server = ThreadingHTTPServer((settings.host, port), AutoRCAHandler)
    except OSError:
        print(f"[error] The server could not listen on the requested address.", file=sys.stderr)
        return 2

    print(f"AutoRCA UI listening on http://{settings.host}:{port} (token required)", flush=True)
    print(f"Platform: {platform_name} (Linux is fully supported; macOS is best-effort).", flush=True)
    print(f"Allowed roots: {', '.join(roots)}", flush=True)
    print(f"Max file size: {settings.max_file_bytes} bytes", flush=True)
    if token_path is not None:
        print(f"Web token file: {token_path} (mode 0600; the token itself is never printed)", flush=True)
    print(
        "Open http://{host}:{port}/#t=<token> to sign the page in without typing the token.".format(
            host=settings.host, port=port
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
