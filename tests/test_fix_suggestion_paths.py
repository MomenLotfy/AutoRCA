"""Fix suggestion completion: bundle and web reports.

Contract: diagnosed -> deterministic steps with approval_required true,
never auto-applied; abstained/failed -> None. Patch-like guidance only
with the CLI --suggest-fix flag (bundle included), placeholder values
only, no secret values anywhere. Bundle correlation verdicts and the
web deterministic decision are unchanged; history storage is unchanged
(the suggestion is not added to the history whitelist).
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import web_app
from cli.main import main as cli_main
from reporting.fix_suggestion import add_bundle_fix_suggestions

REPO_ROOT = Path(__file__).resolve().parents[1]
INCIDENT = REPO_ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT001-10"
BUNDLES = REPO_ROOT / "evaluation" / "bundles"
SECRET = "Sup3rSecret99"


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.delenv("AUTORCA_METRICS_DIR", raising=False)

    class _FailingClient:
        def __init__(self, **kwargs) -> None:
            pass

        def generate(self, request):
            raise web_app.LLMClientError("provider unavailable in tests")

    monkeypatch.setattr(web_app, "OpenAICompatibleLLMClient", _FailingClient)


def _result(ft="FT001", status="diagnosed", data=None):
    obs = SimpleNamespace(id="O1", data=data or {})
    selected = SimpleNamespace(
        label="x", failure_type_id=ft,
        links=[SimpleNamespace(evidence_id="E1", relation="supports")],
    ) if status == "diagnosed" else None
    return SimpleNamespace(
        decision=SimpleNamespace(status=status),
        selected=selected,
        observations=[obs],
        evidence_list=[{"id": "E1", "observation_id": "O1",
                        "polarity": "supports"}],
    )


# ------------------------------------------------------------------ bundle

def _bundle_report():
    return {
        "bundle_id": "b",
        "services": {
            "upstream": {"status": "diagnosed",
                         "label": "missing_environment_variable",
                         "failure_type": "FT001"},
            "caller": {"status": "abstained", "label": None,
                       "failure_type": None},
        },
        "correlations": [{"caller": "caller", "upstream": "upstream",
                          "verdict": "abstained", "reason": "r"}],
        "root_cause": {"service": "upstream",
                       "label": "missing_environment_variable",
                       "failure_type": "FT001"},
    }


def test_bundle_helper_diagnosed_abstain_and_root():
    report = _bundle_report()
    results = {
        "upstream": _result("FT001", data={"key": "DATABASE_URL",
                                           "value": SECRET}),
        "caller": _result(status="abstained"),
    }
    add_bundle_fix_suggestions(report, results)
    upstream = report["services"]["upstream"]["fix_suggestion"]
    assert upstream["failure_type_id"] == "FT001"
    assert upstream["approval_required"] is True
    assert "DATABASE_URL" in upstream["steps"][0]
    assert "patch_guidance" not in upstream  # flag only
    assert report["services"]["caller"]["fix_suggestion"] is None
    assert report["root_cause"]["fix_suggestion"] == upstream
    assert SECRET not in json.dumps(report)
    # Correlation untouched.
    assert report["correlations"][0]["verdict"] == "abstained"


def test_bundle_helper_patch_only_with_flag_and_no_root():
    report = _bundle_report()
    report["root_cause"] = None
    results = {"upstream": _result("FT001", data={"key": "DATABASE_URL"}),
               "caller": _result(status="analysis_failed")}
    add_bundle_fix_suggestions(report, results, include_patch=True)
    upstream = report["services"]["upstream"]["fix_suggestion"]
    assert "DATABASE_URL=" in upstream["patch_guidance"]
    assert SECRET not in upstream["patch_guidance"]
    assert report["services"]["caller"]["fix_suggestion"] is None
    assert report["root_cause"] is None


def _bundle_args(tmp_path, name, extra=()):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    if not (repo / ".git").exists():
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
    bundle_file = tmp_path / "bundle.json"
    bundle_file.write_text(
        (BUNDLES / name / "bundle.json").read_text(encoding="utf-8"),
        encoding="utf-8")
    return ["analyze", f"--repo={repo}", f"--allow-root={tmp_path}",
            "--no-diff", "--environment=production",
            f"--bundle={bundle_file}", *extra]


def test_bundle_cli_json_and_text_carry_suggestion(tmp_path, capsys):
    args = _bundle_args(tmp_path, "wave7d-positive", ["--format=json"])
    assert cli_main(args) == 0
    report = json.loads(capsys.readouterr().out)
    root = report["root_cause"]
    assert root is not None
    suggestion = root["fix_suggestion"]
    assert suggestion is not None
    assert suggestion["approval_required"] is True
    assert suggestion["steps"]
    assert "patch_guidance" not in suggestion
    for service in report["services"].values():
        assert "fix_suggestion" in service
        if service["status"] != "diagnosed":
            assert service["fix_suggestion"] is None

    args = _bundle_args(tmp_path, "wave7d-positive")
    assert cli_main(args) == 0
    out = capsys.readouterr().out
    assert "Fix suggestion for" in out
    assert "approve before applying" in out
    assert "never applies" in out


def test_bundle_cli_suggest_fix_flag_adds_patch_guidance(tmp_path, capsys):
    args = _bundle_args(tmp_path, "wave7d-positive",
                        ["--format=json", "--suggest-fix"])
    assert cli_main(args) == 0
    report = json.loads(capsys.readouterr().out)
    suggestions = [s["fix_suggestion"] for s in report["services"].values()
                   if s["fix_suggestion"]]
    assert suggestions
    assert all(s["approval_required"] is True for s in suggestions)


# --------------------------------------------------------------------- web

def _web_settings(roots):
    return web_app.WebSettings(host="127.0.0.1", token="test-token",
                               allowed_roots=roots)


def test_web_deterministic_carries_suggestion_no_patch():
    payload = {"environment": "production",
               "k8s_pod": str(INCIDENT / "pod.json"),
               "docker_log": str(INCIDENT / "previous.log"),
               "full_name": "demo/repo"}
    result = web_app.analyze_incident(payload, _web_settings((REPO_ROOT,)))
    deterministic = result["deterministic"]
    assert deterministic["root_cause"] == "missing_environment_variable"
    suggestion = deterministic["fix_suggestion"]
    assert suggestion["failure_type_id"] == "FT001"
    assert suggestion["approval_required"] is True
    assert suggestion["steps"]
    assert "patch_guidance" not in suggestion  # web has no flag
    assert SECRET not in json.dumps(result)


def test_web_abstain_has_no_suggestion(tmp_path):
    result = web_app.analyze_incident(
        {"environment": "local"}, _web_settings((tmp_path,)),
        uploads={"traceback": f"hello world {SECRET}\n"})
    deterministic = result["deterministic"]
    assert deterministic["status"] == "abstained"
    assert deterministic["fix_suggestion"] is None
    assert SECRET not in json.dumps(deterministic["fix_suggestion"])


def test_web_ui_block_present_and_text_only():
    static = REPO_ROOT / "web" / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    js = (static / "app.js").read_text(encoding="utf-8")
    assert 'id="fix-suggestion-block"' in html
    assert "approve before applying" in html
    assert "fix_suggestion" in js
    assert "item.textContent = step" in js  # never innerHTML for steps
