"""Wave 4a: web source parity by path, optional repo, strict field typing.

New fields (k8s_pod, k8s_events, docker_events, kernel_log) are server paths
read through the same AccessPolicy as the existing three; the recorded
corpus incident INC-FT001-10 (pod + previous.log) must diagnose from the
web API with no repository at all. Auth/Host/rate checks are unchanged.
"""
from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import web_app
from web_app import AutoRCAHandler, RateLimiter, WebSettings

TEST_TOKEN = "test-token-for-web-sources"
REPO_ROOT = Path(__file__).resolve().parents[1]
INCIDENT = REPO_ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT001-10"


@pytest.fixture(autouse=True)
def _no_llm_network(monkeypatch):
    """Selected diagnoses must never reach a real model provider in tests."""

    class _FailingClient:
        def __init__(self, **kwargs) -> None:
            pass

        def generate(self, request):
            raise web_app.LLMClientError("provider unavailable in tests")

    monkeypatch.setattr(web_app, "OpenAICompatibleLLMClient", _FailingClient)


@pytest.fixture()
def make_server():
    started = []

    def start(**overrides):
        settings = WebSettings(host="127.0.0.1", **overrides)
        handler = type(
            "ScopedAutoRCAHandler",
            (AutoRCAHandler,),
            {"settings": settings, "limiter": RateLimiter()},
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        started.append((server, thread))
        return f"http://127.0.0.1:{server.server_port}"

    yield start

    for server, thread in started:
        server.shutdown()
        thread.join()


def _post(base_url, payload, headers=None):
    request = urllib.request.Request(
        f"{base_url}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8") or "{}")


def _settings(*roots, **overrides):
    return WebSettings(host="127.0.0.1", token=TEST_TOKEN,
                       allowed_roots=tuple(roots), **overrides)


# ---------------------------------------------------------------------------
# Source parity: recorded k8s incident diagnoses with no repository
# ---------------------------------------------------------------------------
def test_recorded_k8s_incident_diagnoses_without_repo():
    result = web_app.analyze_incident(
        {
            "environment": "local",
            "k8s_pod": str(INCIDENT / "pod.json"),
            "docker_log": str(INCIDENT / "previous.log"),
        },
        _settings(REPO_ROOT),
    )
    deterministic = result["deterministic"]
    assert deterministic["status"] == "diagnosed"
    assert deterministic["root_cause"] == "missing_environment_variable"
    assert deterministic["confidence_kind"] == "rule_weight"
    assert deterministic["commit_sha"] is None
    assert deterministic["branch"] is None
    assert deterministic["repository"] is None
    sources = {item["source"] for item in deterministic["evidence_summary"]}
    assert "docker_output" in sources


def test_recorded_k8s_incident_via_api(make_server):
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(REPO_ROOT,))
    status, body = _post(
        base_url,
        {
            "environment": "local",
            "k8s_pod": str(INCIDENT / "pod.json"),
            "docker_log": str(INCIDENT / "previous.log"),
        },
        headers={"X-AutoRCA-Token": TEST_TOKEN},
    )
    assert status == 200
    assert body["deterministic"]["root_cause"] == "missing_environment_variable"


def test_pod_alone_abstains_without_repo():
    result = web_app.analyze_incident(
        {"environment": "local", "k8s_pod": str(INCIDENT / "pod.json")},
        _settings(REPO_ROOT),
    )
    assert result["deterministic"]["status"] == "abstained"
    assert result["deterministic"]["root_cause"] is None


@pytest.mark.parametrize(
    "field,content",
    [
        ("k8s_events", '{"kind": "List", "items": []}\n'),
        ("docker_events",
         '{"Type": "container", "Action": "die", "Actor": {"ID": "abc123", '
         '"Attributes": {"exitCode": "1", "name": "app"}}, '
         '"timeNano": 1767000000000000000}\n'),
        ("kernel_log", "kernel: normal boot line, nothing failed\n"),
    ],
)
def test_each_new_source_reaches_pipeline(tmp_path, field, content):
    evidence = tmp_path / "evidence.txt"
    evidence.write_text(content, encoding="utf-8")
    result = web_app.analyze_incident(
        {"environment": "local", field: str(evidence)},
        _settings(tmp_path),
    )
    deterministic = result["deterministic"]
    assert deterministic["status"] in {"abstained", "diagnosed"}
    seen = {entry.get("source") for entry in deterministic["extraction"]}
    assert field in seen


def test_malformed_pod_json_is_analysis_failed_not_abstention(make_server, tmp_path):
    # Existing engine semantics: the only extractor failed, so the analysis
    # did not complete. That is analysis_failed (500), never an abstention
    # dressed up as a completed analysis, and never a root cause.
    bad = tmp_path / "pod.json"
    bad.write_text("{not json at all\n", encoding="utf-8")
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    status, body = _post(
        base_url,
        {"environment": "local", "k8s_pod": str(bad)},
        headers={"X-AutoRCA-Token": TEST_TOKEN},
    )
    assert status == 500
    assert body["deterministic"]["status"] == "analysis_failed"
    assert body["deterministic"]["root_cause"] is None


# ---------------------------------------------------------------------------
# Optional repo contract + strict typing
# ---------------------------------------------------------------------------
def test_no_repo_and_no_sources_is_400(make_server, tmp_path):
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    status, body = _post(
        base_url,
        {"environment": "local"},
        headers={"X-AutoRCA-Token": TEST_TOKEN},
    )
    assert status == 400
    assert "real Git repository" in body["error"]


def test_commit_without_repo_is_400(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("starting\n", encoding="utf-8")
    with pytest.raises(web_app.AnalysisRequestError, match="commit field requires"):
        web_app.analyze_incident(
            {"environment": "local", "commit": "abc1234", "docker_log": str(log)},
            _settings(tmp_path),
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("repo", 123),
        ("environment", ["local"]),
        ("full_name", {"name": "x"}),
        ("no_diff", "yes"),
        ("traceback", 123),
        ("docker_log", ["x"]),
        ("ci_log", {"path": "x"}),
        ("k8s_pod", 123),
        ("k8s_events", ["x"]),
        ("docker_events", True),
        ("kernel_log", 1.5),
    ],
)
def test_wrong_field_types_are_400(tmp_path, field, value):
    payload = {"environment": "local", field: value}
    if field == "environment":
        payload = {"environment": value, "docker_log": str(tmp_path / "x.log")}
    with pytest.raises(web_app.AnalysisRequestError, match="must be"):
        web_app.analyze_incident(payload, _settings(tmp_path))


# ---------------------------------------------------------------------------
# Same access policy: traversal / symlink / oversize, uniform denial
# ---------------------------------------------------------------------------
def test_k8s_pod_outside_roots_denied_uniformly(make_server, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "pod.json"
    outside.write_text("{}\n", encoding="utf-8")
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(allowed,))
    for path in (str(outside), f"{allowed}/../pod.json", str(allowed / "missing.json")):
        status, body = _post(
            base_url,
            {"environment": "local", "k8s_pod": path},
            headers={"X-AutoRCA-Token": TEST_TOKEN},
        )
        assert status == 400
        assert body["error"] == "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."


def test_k8s_events_symlink_escape_denied(make_server, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    secret = tmp_path / "secret.json"
    secret.write_text("{}\n", encoding="utf-8")
    link = allowed / "events.json"
    os.symlink(secret, link)
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(allowed,))
    status, body = _post(
        base_url,
        {"environment": "local", "k8s_events": str(link)},
        headers={"X-AutoRCA-Token": TEST_TOKEN},
    )
    assert status == 400
    assert body["error"] == "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."


def test_oversized_kernel_log_is_413(make_server, tmp_path):
    big = tmp_path / "kernel.log"
    big.write_text("x" * 65, encoding="utf-8")
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,),
                           max_file_bytes=64)
    status, body = _post(
        base_url,
        {"environment": "local", "kernel_log": str(big)},
        headers={"X-AutoRCA-Token": TEST_TOKEN},
    )
    assert status == 413
    assert body["error"] == "The file is larger than the allowed limit."


# ---------------------------------------------------------------------------
# Auth / Host checks unchanged for the new fields
# ---------------------------------------------------------------------------
def test_new_fields_still_require_token(make_server, tmp_path):
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    status, _ = _post(base_url, {"environment": "local", "k8s_pod": "/tmp/pod.json"})
    assert status == 401


def test_new_fields_still_check_host(make_server, tmp_path):
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(tmp_path,))
    status, _ = _post(
        base_url,
        {"environment": "local", "k8s_pod": "/tmp/pod.json"},
        headers={"X-AutoRCA-Token": TEST_TOKEN, "Host": "evil.example.com"},
    )
    assert status == 421


# ---------------------------------------------------------------------------
# UI: fields present, repo optional, confidence labeled as rule weight
# ---------------------------------------------------------------------------
def test_ui_has_kubernetes_fields_and_rule_weight_label(make_server):
    base_url = make_server(token=TEST_TOKEN, allowed_roots=(REPO_ROOT,))
    with urllib.request.urlopen(f"{base_url}/") as response:
        html = response.read().decode("utf-8")
    for field in ("k8s_pod", "k8s_events", "docker_events", "kernel_log"):
        assert f'name="{field}"' in html
    assert "optional if evidence files given" in html
    assert "rule weight, not a probability" in html
    with urllib.request.urlopen(f"{base_url}/app.js") as response:
        js = response.read().decode("utf-8")
    assert "Kubernetes pod" in js
    assert "Math.round(confidence * 100)" not in js
