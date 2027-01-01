from __future__ import annotations

import json
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import web_app
from web_app import AutoRCAHandler


TEST_TOKEN = "test-token-for-web-app"


@pytest.fixture(autouse=True)
def _isolate_opt_in_stores(monkeypatch):
    """Web tests never touch the owner's real memory/metrics dirs.

    AUTORCA_MEMORY_DIR / AUTORCA_METRICS_DIR exported in a shell
    must not leak into pytest: web analyze records into them, so
    counts would differ between runs and pollute real stores.
    Tests that want these stores set them explicitly.
    """
    monkeypatch.delenv("AUTORCA_MEMORY_DIR", raising=False)
    monkeypatch.delenv("AUTORCA_METRICS_DIR", raising=False)


@pytest.fixture()
def web_server(tmp_path):
    """خادم الاختبار بيضبط توكن وجذور مسموحة زي أي تشغيل حقيقي من 5B."""
    handler = type(
        "ScopedAutoRCAHandler",
        (AutoRCAHandler,),
        {
            "settings": web_app.WebSettings(
                host="127.0.0.1",
                token=TEST_TOKEN,
                allowed_roots=(tmp_path,),
            ),
            "limiter": web_app.RateLimiter(),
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


def test_ui_serves_real_analysis_form(web_server):
    with urllib.request.urlopen(f"{web_server}/") as response:
        body = response.read().decode("utf-8")
    assert response.status == 200
    assert "REAL INCIDENT INPUT" in body
    assert "/api/analyze" in urllib.request.urlopen(f"{web_server}/app.js").read().decode("utf-8")


def test_ui_api_fails_fast_for_missing_real_repository(web_server):
    request = urllib.request.Request(
        f"{web_server}/api/analyze",
        data=json.dumps({}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-AutoRCA-Token": TEST_TOKEN},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)
    assert error.value.code == 400
    assert "real Git repository" in error.value.read().decode("utf-8")


def _run_git(repo: Path, *args: str) -> None:
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def _strip_volatile(value):
    """بيشيل الـanalysis_id والتواريخ من نتيجة حقيقية عشان نقارن القرار نفسه."""
    if isinstance(value, dict):
        return {
            key: _strip_volatile(item)
            for key, item in value.items()
            if key not in {"analysis_id", "extracted_at",
                           "incident_memory"}
        }
    if isinstance(value, list):
        return [_strip_volatile(item) for item in value]
    return value


def _real_incident(tmp_path) -> dict:
    repo = tmp_path / "incident_repo"
    repo.mkdir()
    _run_git(repo, "init", "-q")
    _run_git(repo, "config", "user.email", "test@local")
    _run_git(repo, "config", "user.name", "Test")

    env_file = repo / ".env"
    env_file.write_text("DEBUG=true\nPORT=8000\nSECRET_KEY=envSecretValue123456\n", encoding="utf-8")
    _run_git(repo, "add", "-A")
    _run_git(repo, "commit", "-q", "-m", "Initial working deployment")

    env_file.write_text("DEBUG=true\nSECRET_KEY=envSecretValue123456\n", encoding="utf-8")
    _run_git(repo, "add", "-A")
    _run_git(repo, "commit", "-q", "-m", "Remove PORT by mistake")

    traceback_file = tmp_path / "app_traceback.log"
    traceback_file.write_text(
        "Traceback (most recent call last):\n"
        '  File "/srv/app.py", line 12, in <module>\n'
        '    port = os.environ["PORT"]\n'
        "KeyError: 'PORT'\n"
        "ERROR:    Application startup failed. Exiting.\n",
        encoding="utf-8",
    )
    return {
        "repo": str(repo),
        "environment": "production",
        "traceback": str(traceback_file),
        "full_name": "demo/repo",
    }


def test_deterministic_rca_survives_an_llm_failure(tmp_path, monkeypatch):
    """
    فشل الـLLM ما بيمنعش ولا بيغيّر القرار الحتمي.

    بنشغّل نفس الحادثة الحقيقية مرتين: مرة والـLLM بيرجّع رد ثابت (من غير
    شبكة)، ومرة والـLLM بيرمي LLMClientError. القرار في الحالتين لازم يكون
    واحد، والفشل يظهر في llm_error بدل ما يضيّع التحليل.
    """
    payload = _real_incident(tmp_path)
    settings = web_app.WebSettings(
        host="127.0.0.1",
        token=TEST_TOKEN,
        allowed_roots=(tmp_path,),
    )

    class _WorkingService:
        """خدمة شرح شغالة، من غير شبكة ولا credentials."""

        def __init__(self, client=None, validator=None) -> None:
            pass

        def generate_validated(self, request):
            return {"selected_hypothesis_id": "FT001", "explanation": "ok"}

    class _UnusedClient:
        """عميل مش بيستخدم (الخدمة مستبدلة)، بس بيقبل نفس وسيط الوقت الحقيقي."""

        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs

    with monkeypatch.context() as mp:
        # العميل بيتعمل قبل الخدمة، فبنستبدل الاتنين عشان ما يتطلبش credentials.
        mp.setattr(web_app, "OpenAICompatibleLLMClient", _UnusedClient)
        mp.setattr(web_app, "LLMAnalysisService", _WorkingService)
        with_llm = web_app.analyze_incident(payload, settings)

    class _FailingClient:
        """عميل بيرمي خطأ مزود الموديل، من غير شبكة ولا credentials."""

        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs

        def generate(self, request):
            raise web_app.LLMClientError("provider unavailable")

    # بنستبدل العميل الحقيقي (مش الخدمة) عشان المسار الحقيقي كله يشتغل:
    # LLMAnalysisService -> client.generate -> LLMClientError -> llm_error.
    with monkeypatch.context() as mp:
        mp.setattr(web_app, "OpenAICompatibleLLMClient", _FailingClient)
        failed = web_app.analyze_incident(payload, settings)

    baseline = with_llm["deterministic"]
    after = failed["deterministic"]

    # 1) القرار الحتمي اكتمل في الحالتين.
    assert baseline["root_cause"] == "missing_environment_variable"
    assert after["root_cause"] == "missing_environment_variable"

    # 2) النتيجة راجعة وصالحة رغم فشل الـLLM.
    assert isinstance(after, dict) and after["evidence"]

    # 3) root cause / confidence / severity / evidence زي ما هم بالحرف.
    assert _strip_volatile(after) == _strip_volatile(baseline)
    # Sprint 6: دليل واحد مؤهل (traceback) → 0.55 مش 0.90، والـdiff مش دليل.
    assert after["confidence"] == baseline["confidence"] == 0.55
    assert after["severity"] == baseline["severity"] == "critical"
    assert len(after["evidence"]) == len(baseline["evidence"]) == 1

    # 4) الفشل ظاهر في العقد المتفق عليه: llm_error، ومفيش final_rca.
    assert failed["llm_error"] == "provider unavailable"
    assert failed["final_rca"] is None
    assert with_llm["llm_error"] is None
    assert with_llm["final_rca"] == {"selected_hypothesis_id": "FT001", "explanation": "ok"}

    # 5) مفيش تحويل صامت لنتيجة فاشلة: مفيش خطأ تحليل، ومفيش أثر للسر.
    assert "error" not in failed
    assert "envSecretValue123456" not in json.dumps(failed, ensure_ascii=False)
