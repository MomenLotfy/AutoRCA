"""
tests/test_redaction_integration.py
-----------------------------------------------------------------------------
اختبارات تكامل تثبت إن السر ما بيعديش حدود النظام فعليًا — مش بس إن
اختبارات الوحدة نجحت.

كل الاختبارات هنا بتمر على المسار الحقيقي:
مستودع git حقيقي + ملف traceback حقيقي + لوج CI حقيقي → pipeline →
RCARequestBuilder → LLMAnalysisService (بعميل مراقب) → التقرير النهائي →
/api/analyze → السجلات.

كل القيم مزيفة ومكتوبة للاختبار فقط.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import io
import json
import logging
import os
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

import pytest

import llm.openai_client as openai_client_module
from access import AccessPolicy
from collectors.file_collector import FileCollector
from collectors.git_collector import GitCollector
from llm.prompts import build_messages
from llm.service import LLMAnalysisService
from pipeline import AnalysisPipeline, PipelineInput, PipelineResult
from rca_request.rca_request_builder import (
    GenerationOptions,
    RCARequestBuilder,
    RepositoryContext,
)
from redaction import RedactionLogFilter, redact_text
from reporting.incident_report_renderer import IncidentReportRenderer
from web_app import AutoRCAHandler, RateLimiter, WebSettings

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# ---------------------------------------------------------------------------
# أسرار مزيفة (نفس أشكال المزودين، مفيش قيم حقيقية)
# ---------------------------------------------------------------------------
ENV_SECRET = "envSecretValue123456"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
AWS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)
DB_PASSWORD = "dbPassword12345"
DB_URL = f"postgres://appuser:{DB_PASSWORD}@db.internal:5432/app"
BEARER_TOKEN = "abcdef1234567890xyzABC"
PEM_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz\n"
    "-----END RSA PRIVATE KEY-----"
)

ALL_SECRET_VALUES = (
    ENV_SECRET,
    AWS_SECRET,
    AWS_KEY_ID,
    GITHUB_TOKEN,
    JWT_TOKEN,
    DB_PASSWORD,
    BEARER_TOKEN,
    "MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz",
)


def _git(repo: Path, *args: str) -> None:
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.fixture()
def incident(tmp_path):
    """مستودع حقيقي + traceback حقيقي + لوج CI حقيقي، كلهم فيهم أسرار مزيفة."""
    repo = tmp_path / "incident_repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@local")
    _git(repo, "config", "user.name", "Test")

    env_file = repo / ".env"
    env_file.write_text(
        f"DEBUG=true\nPORT=8000\nSECRET_KEY={ENV_SECRET}\n"
        f"AWS_ACCESS_KEY_ID={AWS_KEY_ID}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\n"
        f"DATABASE_URL={DB_URL}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Initial working deployment")

    env_file.write_text(
        f"DEBUG=true\nSECRET_KEY={ENV_SECRET}\n"
        f"AWS_ACCESS_KEY_ID={AWS_KEY_ID}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\n"
        f"DATABASE_URL={DB_URL}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Remove PORT by mistake")

    traceback_file = tmp_path / "app_traceback.log"
    traceback_file.write_text(
        "Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        "    port = os.environ[\"PORT\"]\n"
        f'    client = ApiClient(token="{GITHUB_TOKEN}")\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n"
        f"upstream call failed with Authorization: Bearer {BEARER_TOKEN}\n"
        f"session jwt {JWT_TOKEN}\n"
        f"{PEM_KEY}\n",
        encoding="utf-8",
    )

    ci_log = tmp_path / "ci_build.log"
    ci_log.write_text(
        "[build] step 1/4 checkout\n"
        f"[build] docker login --password={DB_PASSWORD}\n"
        f"[build] exporting GITHUB_TOKEN={GITHUB_TOKEN}\n"
        "[build] step 4/4 done\n",
        encoding="utf-8",
    )

    return {"repo": repo, "traceback": traceback_file, "ci_log": ci_log}


def _read(path: Path) -> str:
    """بيقرأ ملف عبر طبقة الوصول — نفس المسار اللي بيستخدمه الإنتاج (5C)."""
    with AccessPolicy.from_roots([str(path.parent)], max_bytes=8 * 1024 * 1024) as policy:
        authorized = policy.open_text(str(path))
        try:
            return FileCollector.collect(authorized)
        finally:
            os.close(authorized.fd)


def _collector(path, *, env=None) -> GitCollector:
    """GitCollector على دليل مفوّض من طبقة الوصول (عقد 5D)."""
    policy = AccessPolicy.from_roots([str(Path(path).parent)], max_bytes=8 * 1024 * 1024)
    return GitCollector(policy.open_dir(str(path)), env=env)


@pytest.fixture()
def sources(incident):
    """المصادر الحقيقية كما يجمعها النظام فعليًا (git diff + ملفات)."""
    return {
        "git_diff": _collector(incident["repo"]).collect_diff(),
        "traceback": _read(incident["traceback"]),
        "ci_log": _read(incident["ci_log"]),
    }


@pytest.fixture()
def pipeline():
    return AnalysisPipeline.from_config_files(
        PROJECT_ROOT / "rules/rules.config.json",
        PROJECT_ROOT / "taxonomy/taxonomy.yaml",
    )


def _assert_no_secrets(payload: Any, where: str) -> None:
    serialized = payload if isinstance(payload, str) else json.dumps(payload, default=str, ensure_ascii=False)
    for secret in ALL_SECRET_VALUES:
        assert secret not in serialized, f"السر ظهر في {where}: {secret[:6]}…"


def _build_request(pipeline, result, sources):
    builder = RCARequestBuilder(
        rule_engine=pipeline._rule_engine,
        scoring_engine=pipeline._scoring_engine,
        taxonomy_index=pipeline._taxonomy_index,
        rules_config=pipeline._rules_config,
    )
    assert result.selected is not None, "السيناريو لازم ينتج قرار حتمي"
    return builder.build(
        analysis_id=result.analysis_id,
        selected=result.selected,
        all_hypotheses=result.hypotheses,
        evidence_list=result.evidence_list,
        repository_context=RepositoryContext(
            full_name="aboismail12-cyber/AutoRCA",
            branch="main",
            commit_sha="0f1e2d3c4b5a69788796a5b4c3d2e1f009182736",
            environment="production",
        ),
        diff_source=sources["git_diff"],
        log_source=sources["traceback"],
        generation_options=GenerationOptions(
            include_pr_diff=False,
            include_incident_report=False,
            include_fix_steps=True,
        ),
    )


class RecordingLLMClient:
    """عميل مراقب: بيسجّل الطلب اللي وصله فعلًا ويرجّع رد مطابق للمخطط."""

    def __init__(self) -> None:
        self.received: list = []

    def generate(self, request):
        self.received.append(request)
        evidence_ids = [item["evidence_id"] for item in request.supporting_evidence]
        return {
            "schema_version": 1,
            "analysis_id": request.analysis_id,
            "selected_hypothesis_id": request.selected_hypothesis["id"],
            "confidence": request.confidence,
            "explanation": {
                "summary": "PORT was removed from the deployment environment.",
                "reasoning": "The diff removes PORT while the traceback raises KeyError.",
                "cited_evidence_ids": evidence_ids,
            },
            "fix": {
                "description": "Restore PORT.",
                "steps": ["Add PORT back", "Redeploy"],
                "cited_evidence_ids": evidence_ids[:1],
            },
            "pull_request": None,
            "incident_report": None,
            "generation_metadata": {
                "model": "fake-test-model",
                "prompt_version": "1.0.0",
                "generated_at": "2026-12-18T00:00:00+00:00",
            },
        }


# =============================================================================
# 1) خط الأنابيب: بعد الجمع وقبل الأدلة
# =============================================================================


def test_pipeline_observations_and_evidence_hold_no_secrets(pipeline, sources):
    joined_sources = json.dumps(sources)
    assert ENV_SECRET in joined_sources, "الاختبار مش بيثبت حاجة: مفيش سر في المصادر"
    assert GITHUB_TOKEN in joined_sources
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-001", sources=sources))

    observations = [obs.to_dict() for obs in result.observations]
    _assert_no_secrets(observations, "الملاحظات (observations)")
    _assert_no_secrets(result.evidence_list, "الأدلة (evidence_list)")
    assert result.evidence_list, "السيناريو لازم ينتج أدلة"


def test_pipeline_keeps_the_incident_context_after_redaction(pipeline, sources):
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-002", sources=sources))

    joined = json.dumps([obs.to_dict() for obs in result.observations], default=str)
    # اسم المتغير واسم الملف ورسالة الخطأ كلهم لسه موجودين: التنقية استبدلت
    # القيمة فقط، مش السطر.
    assert "PORT" in joined
    assert "app.py" in joined
    assert "KeyError" in joined
    # والتنقية فعلًا اشتغلت على المصادر: نفس السطور بعد التنقية فيها العناصر البديلة.
    redacted_sources = {name: redact_text(text) for name, text in sources.items()}
    assert "[REDACTED:" in json.dumps(redacted_sources)
    assert ENV_SECRET not in json.dumps(redacted_sources)


# =============================================================================
# 2) حمولة الـ LLM: قبل التركيب وقبل الإرسال
# =============================================================================


def test_rca_request_contains_no_secret(pipeline, sources):
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-003", sources=sources))
    request = _build_request(pipeline, result, sources)

    _assert_no_secrets(request.to_dict(), "RCARequest")
    _assert_no_secrets(build_messages(request), "رسائل الـ LLM المبنية")


def test_llm_client_receives_a_redacted_request(pipeline, sources):
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-004", sources=sources))
    request = _build_request(pipeline, result, sources)
    client = RecordingLLMClient()

    final_rca = LLMAnalysisService(client).generate_validated(request)

    assert len(client.received) == 1
    received = client.received[0]
    _assert_no_secrets(received.to_dict(), "الطلب اللي وصله للعميل")
    _assert_no_secrets(build_messages(received), "الرسائل المرسلة للعميل")
    assert final_rca["selected_hypothesis_id"] == request.selected_hypothesis["id"]


def test_http_body_sent_to_the_provider_contains_no_secret(monkeypatch, pipeline, sources):
    """أقوى إثبات: الحمولة الفعلية اللي بتتسلسل للإرسال، مش الطلب بس."""
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-005", sources=sources))
    request = _build_request(pipeline, result, sources)

    captured: Dict[str, bytes] = {}

    class _FakeResponse:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return False

    evidence_ids = [item["evidence_id"] for item in request.supporting_evidence]
    provider_payload = {
        "choices": [
            {
                "message": {
                    "content": json.dumps(
                        {
                            "schema_version": 1,
                            "analysis_id": request.analysis_id,
                            "selected_hypothesis_id": request.selected_hypothesis["id"],
                            "confidence": request.confidence,
                            "explanation": {
                                "summary": "PORT removed.",
                                "reasoning": "Diff removes PORT.",
                                "cited_evidence_ids": evidence_ids,
                            },
                            "fix": {
                                "description": "Restore PORT.",
                                "steps": ["Add PORT"],
                                "cited_evidence_ids": evidence_ids[:1],
                            },
                            "pull_request": None,
                            "incident_report": None,
                            "generation_metadata": {
                                "model": "fake-test-model",
                                "prompt_version": "1.0.0",
                                "generated_at": "2026-12-18T00:00:00+00:00",
                            },
                        }
                    )
                }
            }
        ]
    }

    def _fake_urlopen(http_request, timeout=None):
        captured["body"] = http_request.data
        return _FakeResponse(json.dumps(provider_payload).encode("utf-8"))

    monkeypatch.setattr(openai_client_module.urllib.request, "urlopen", _fake_urlopen)

    client = openai_client_module.OpenAICompatibleLLMClient(
        api_key="test-key-not-real", model="test-model"
    )
    client.generate(request)

    assert "body" in captured, "مفيش حمولة اتسجلت — الاختبار مش بيثبت حاجة"
    _assert_no_secrets(captured["body"].decode("utf-8"), "الحمولة الفعلية المرسلة للمزود")


# =============================================================================
# 3) التقرير النهائي
# =============================================================================


def test_final_report_contains_no_secret(pipeline, sources):
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-006", sources=sources))
    renderer = IncidentReportRenderer(pipeline._rules_config.fix_hints)

    report = renderer.render(result, commit_sha="0f1e2d3c4b5a69788796a5b4c3d2e1f009182736")

    _assert_no_secrets(report, "التقرير النهائي")
    assert "Root Cause Analysis" in report
    assert "Supporting Evidence" in report


# =============================================================================
# 4) رد الـ API
# =============================================================================


@pytest.fixture()
def web_server(tmp_path):
    # من 5B الخادم بيلزم توكن وجذور مسموحة؛ الاختبار بيضبط الاتنين.
    handler = type(
        "ScopedAutoRCAHandler",
        (AutoRCAHandler,),
        {
            "settings": WebSettings(
                host="127.0.0.1",
                token="test-token-for-integration",
                allowed_roots=(tmp_path,),
            ),
            "limiter": RateLimiter(),
        },
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join()


def _post(base_url: str, payload: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-AutoRCA-Token": "test-token-for-integration",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}")


def test_api_response_contains_no_secret(web_server, incident):
    status, body = _post(
        web_server,
        {
            "repo": str(incident["repo"]),
            "environment": "production",
            "traceback": str(incident["traceback"]),
            "ci_log": str(incident["ci_log"]),
        },
    )

    assert status == 200, body
    _assert_no_secrets(body, "رد الـ API")
    assert body["deterministic"]["evidence"], "الرد لازم يحتوي الأدلة زي ما هي"
    assert body["deterministic"]["root_cause"]


# =============================================================================
# 5) السجلات
# =============================================================================


def test_log_filter_keeps_secrets_out_of_logs():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("autorca.redaction.test")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)
    logger.addFilter(RedactionLogFilter())

    try:
        logger.info("provider call failed with Authorization: Bearer %s", BEARER_TOKEN)
        try:
            raise RuntimeError(f"upstream rejected token {GITHUB_TOKEN}")
        except RuntimeError:
            logger.exception("analysis failed for %s", DB_URL)
    finally:
        logger.removeHandler(handler)
        logger.filters.clear()

    output = stream.getvalue()
    _assert_no_secrets(output, "السجلات")
    assert "provider call failed" in output
    assert "RuntimeError" in output


# =============================================================================
# 6) مفيش أثر على القرار الحتمي
# =============================================================================


def test_decision_confidence_and_severity_are_unchanged(pipeline, sources):
    """نفس الحادثة بقيم سر مختلفة لازم تطلع نفس القرار بالظبط."""
    other_sources = {
        name: text.replace(ENV_SECRET, "anotherSecretValue999")
        .replace(GITHUB_TOKEN, "ghp_000000000000000000000000000000000000")
        .replace(DB_PASSWORD, "differentDbPassword42")
        .replace(BEARER_TOKEN, "9999999999999999zzzz")
        .replace(JWT_TOKEN, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI5OTkifQ.signatureparthere")
        for name, text in sources.items()
    }

    first = pipeline.run(PipelineInput(analysis_id="AR20261218-007", sources=sources))
    second = pipeline.run(PipelineInput(analysis_id="AR20261218-007", sources=other_sources))

    def _summary(result):
        return {
            "hypotheses": [(h.id, h.failure_type_id, h.score, h.status) for h in result.hypotheses],
            "selected": result.selected.failure_type_id if result.selected else None,
            "confidence": (
                pipeline.compute_confidence(result.selected.score) if result.selected else None
            ),
            "severity": (
                pipeline.resolve_severity(
                    result.selected.failure_type_id, {"environment": "production"}
                )
                if result.selected
                else None
            ),
            "evidence_count": len(result.evidence_list),
        }

    assert _summary(first) == _summary(second)


def test_redaction_does_not_remove_evidence_lines(pipeline, sources):
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-008", sources=sources))

    assert result.selected is not None
    # Sprint 6: سطر الـ .env المحذوف بيتستخرج كـobservation لكنه مش دليل
    # مؤهل (CR002 محتاج lookup/context)، فالدليل المؤهل هو الـtraceback.
    assert len(result.evidence_list) >= 1
    sources_seen = {item["source"] for item in result.evidence_list}
    assert "traceback" in sources_seen
    kinds_seen = {observation.kind for observation in result.observations}
    assert "diff_removed_line" in kinds_seen, "التنقية شالت سطر الدليل قبل الاستخراج"


def test_renderer_redacts_a_secret_inside_evidence(pipeline, sources):
    """حد التقرير لوحده: دليل فيه سر لازم يطلع في التقرير منقّى."""
    result = pipeline.run(PipelineInput(analysis_id="AR20261218-009", sources=sources))
    poisoned = PipelineResult(
        analysis_id=result.analysis_id,
        observations=list(result.observations),
        evidence_list=[
            dict(item, raw_reference=f"SECRET_KEY={ENV_SECRET}") for item in result.evidence_list
        ],
        hypotheses=list(result.hypotheses),
    )
    renderer = IncidentReportRenderer(pipeline._rules_config.fix_hints)

    report = renderer.render(poisoned, commit_sha=None)

    assert ENV_SECRET not in report
    assert "[REDACTED:SECRET]" in report


def test_long_private_key_does_not_reach_any_output(tmp_path, pipeline, web_server):
    """مفتاح أطول من 8000 حرف: مفيش أي جزء منه في الملاحظات ولا الأدلة ولا التقرير ولا الرد."""
    import string

    alphabet = string.ascii_letters + string.digits + "+/"
    raw = "".join(alphabet[i % len(alphabet)] for i in range(12000))
    key_body = "\n".join(raw[i:i + 64] for i in range(0, len(raw), 64))
    repo = tmp_path / "long_key_repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@local")
    _git(repo, "config", "user.name", "Test")
    (repo / ".env").write_text("DEBUG=true\nPORT=8000\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Initial deployment")
    (repo / ".env").write_text("DEBUG=true\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Remove PORT")

    traceback_file = tmp_path / "long_key_traceback.log"
    traceback_file.write_text(
        "Traceback (most recent call last):\n"
        '  File "app.py", line 12, in <module>\n'
        "KeyError: 'PORT'\n"
        f"-----BEGIN RSA PRIVATE KEY-----\n{key_body}\n-----END RSA PRIVATE KEY-----\n"
        "[build] done\n",
        encoding="utf-8",
    )

    sources = {
        "git_diff": _collector(repo).collect_diff(),
        "traceback": _read(traceback_file),
    }
    assert key_body.splitlines()[0] in sources["traceback"], "الاختبار مش بيثبت حاجة"

    result = pipeline.run(PipelineInput(analysis_id="AR20261218-010", sources=sources))
    renderer = IncidentReportRenderer(pipeline._rules_config.fix_hints)
    report = renderer.render(result)
    status, body = _post(
        web_server,
        {
            "repo": str(repo),
            "environment": "production",
            "traceback": str(traceback_file),
        },
    )

    outputs = {
        "observations": json.dumps([obs.to_dict() for obs in result.observations], default=str),
        "evidence": json.dumps(result.evidence_list, default=str),
        "report": report,
        "api": json.dumps(body),
    }
    assert status == 200
    for line in key_body.splitlines():
        for where, output in outputs.items():
            assert line not in output, f"جزء من المفتاح ظهر في {where}"
    assert "[build] done" in sources["traceback"]
