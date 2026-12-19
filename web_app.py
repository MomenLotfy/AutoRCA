from __future__ import annotations

import hmac
import json
import mimetypes
import os
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple
from urllib.parse import urlparse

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


class AnalysisRequestError(ValueError):
    pass


@dataclass(frozen=True)
class WebSettings:
    """
    إعدادات تشغيل الواجهة. الافتراضي: استماع محلي فقط، بلا توكن.

    الخادم يرفض أن يستمع على عنوان غير محلي بدون توكن وقائمة مسارات
    مسموحة، لأن نقطة /api/analyze تقرأ ملفات ومسار Git من القرص ويمكن أن
    تُنفق استدعاءً مدفوعًا لمزود الموديل.
    """

    host: str = "127.0.0.1"
    token: Optional[str] = None
    rate_limit: int = 10
    rate_window_seconds: int = 60
    allowed_roots: Tuple[Path, ...] = ()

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
    )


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
    if settings.token is None:
        return True
    if not provided:
        return False
    return hmac.compare_digest(provided, settings.token)


def resolve_input_path(raw: str, settings: WebSettings, field: str) -> str:
    path = Path(raw).expanduser()
    if not path.exists():
        raise AnalysisRequestError(f"The {field} path does not exist: {raw}")
    resolved = path.resolve()
    if settings.allowed_roots and not any(
        resolved == root or root in resolved.parents for root in settings.allowed_roots
    ):
        raise AnalysisRequestError(
            f"The {field} path is outside the directories this server is allowed to read."
        )
    return str(resolved)


def _analysis_id() -> str:
    return f"AR{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S%f')[:-3]}"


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

    repo_path = resolve_input_path(repo, settings, "repository")
    try:
        git = GitCollector(repo_path)
    except GitCollectorError as exc:
        raise AnalysisRequestError(str(exc)) from exc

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
        if raw_path:
            try:
                sources[source_name] = FileCollector.collect(
                    resolve_input_path(raw_path, settings, field)
                )
            except FileCollectorError as exc:
                raise AnalysisRequestError(str(exc)) from exc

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
        "repository": str(payload.get("full_name", "")).strip() or Path(repo_path).name,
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
    server_version = "AutoRCAWeb/1.1"
    settings: WebSettings = load_settings()
    limiter: RateLimiter = RateLimiter()

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------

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

        settings = self.settings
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

        if not token_matches(self._provided_token(), settings):
            self._send_json(
                {"error": "This server requires an access token. Set AUTORCA_WEB_TOKEN on the server and paste the same token here."},
                401,
                extra_headers={"WWW-Authenticate": 'Bearer realm="AutoRCA"'},
            )
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > MAX_REQUEST_BYTES:
            self._send_json({"error": "Request is too large."}, 413)
            return

        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(payload, dict):
                raise AnalysisRequestError("The request body must be a JSON object.")
            result = analyze_incident(payload, settings)
            self._send_json(result, 200)
        except (json.JSONDecodeError, AnalysisRequestError) as exc:
            self._send_json({"error": redact_text(str(exc))}, 400)
        except Exception as exc:  # noqa: BLE001 - the UI needs one clear message
            self._send_json({"error": redact_text(f"Analysis failed: {exc}")}, 500)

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
        path = (STATIC_ROOT / name).resolve()
        if STATIC_ROOT not in path.parents or not path.is_file():
            self._send_json({"error": "Not found"}, 404)
            return
        content = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(str(path))[0] or "text/plain")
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
        print(f"[web] {self.address_string()} - {format % args}", file=sys.stderr)


def main() -> int:
    # أي سجل يكتب من هنا ورايح بيتنقى قبل ما يوصل لأي output.
    install_log_filter()
    settings = load_settings()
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

    AutoRCAHandler.settings = settings
    AutoRCAHandler.limiter = RateLimiter()

    port = int(os.environ.get("PORT") or os.environ.get("AUTORCA_WEB_PORT") or "5000")
    server = ThreadingHTTPServer((settings.host, port), AutoRCAHandler)
    auth_note = "token required" if settings.requires_token else "no token, local only"
    print(f"AutoRCA UI listening on http://{settings.host}:{port} ({auth_note})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
