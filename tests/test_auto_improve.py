"""Auto Analyze improvement: relevance, multi-run, abstention UI."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from collectors import auto_collect

ROOT = Path(__file__).resolve().parents[1]


def _done(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_project_hint_from_repo_and_path():
    assert auto_collect.project_hint(github_repo="MomenLotfy/AutoRCA") == "autorca"
    assert auto_collect.project_hint(local_repo="/home/x/Desktop/AutoRCA") == "autorca"
    assert auto_collect.project_hint() is None


def test_docker_ignores_unrelated_containers(monkeypatch):
    def fake(argv, timeout=20):
        assert argv[1] == "ps"
        return _done("aaaaaaaaaaaa\tmicroshop-api\texited\tmicroshop/api\t\n"
                     "bbbbbbbbbbbb\tingress\trunning\tnginx\t\n")
    monkeypatch.setattr(auto_collect, "_run", fake)
    sources, statuses = {}, []
    auto_collect.collect_docker(sources, statuses, project="autorca")
    assert sources == {}
    assert statuses[0]["state"] == "unavailable"
    assert "unrelated" in statuses[0]["detail"]


def test_docker_prefers_related_exited(monkeypatch):
    calls = []
    def fake(argv, timeout=20):
        calls.append(argv)
        if argv[1] == "ps":
            return _done("aaaaaaaaaaaa\tother\texited\tother/img\t\n"
                         "bbbbbbbbbbbb\tautorca-web\texited\tautorca:0.3.0\t\n")
        return _done("", "Error: DATABASE_URL is not set\n")
    monkeypatch.setattr(auto_collect, "_run", fake)
    sources, statuses = {}, []
    auto_collect.collect_docker(sources, statuses, project="autorca")
    assert calls[-1][-1] == "bbbbbbbbbbbb"
    assert "related to 'autorca'" in statuses[0]["detail"]


def test_kubernetes_ignores_unrelated_pods(monkeypatch):
    pod = {"metadata": {"name": "ingress-nginx-1", "namespace": "ingress-nginx",
                        "labels": {"app": "ingress-nginx"}},
           "spec": {"containers": [{"name": "c", "image": "nginx"}]},
           "status": {"phase": "Running"}}
    monkeypatch.setattr(auto_collect, "_run",
                        lambda argv, timeout=20: _done(json.dumps({"items": [pod]})))
    sources, statuses = {}, []
    auto_collect.collect_kubernetes(sources, statuses, project="autorca")
    assert sources == {}
    assert statuses[0]["state"] == "unavailable"
    assert "unrelated" in statuses[0]["detail"]


def test_kubernetes_collects_related_by_label(monkeypatch):
    pod = {"metadata": {"name": "web-1", "namespace": "prod",
                        "labels": {"app.kubernetes.io/name": "autorca"}},
           "spec": {"containers": [{"name": "web", "image": "autorca:0.3.0"}]},
           "status": {"phase": "Failed"}}
    def fake(argv, timeout=20):
        if argv[1:3] == ["get", "pods"]:
            return _done(json.dumps({"items": [pod]}))
        return _done("crashed\n")
    monkeypatch.setattr(auto_collect, "_run", fake)
    monkeypatch.setattr("collectors.k8s_collect.events_of",
                        lambda n, ns, c: {"kind": "List", "items": []})
    sources, statuses = {}, []
    auto_collect.collect_kubernetes(sources, statuses, project="autorca")
    assert statuses[0]["state"] == "collected"
    assert "related to 'autorca'" in statuses[0]["detail"]


def test_github_collects_up_to_five_candidates(monkeypatch):
    runs = [{"run_id": 100 + i} for i in range(7)]
    monkeypatch.setattr("collectors.ci_collect.list_failed_runs",
                        lambda repo, limit=5, timeout=None: runs[:limit])
    monkeypatch.setattr("collectors.ci_collect.collect_log_text",
                        lambda repo, run_id, timeout=None: ("failure", f"log {run_id}\n"))
    sources, statuses, candidates = {}, [], []
    auto_collect.collect_github("owner/repo", sources, statuses,
                                candidates=candidates)
    assert [c["run_id"] for c in candidates] == [100, 101, 102, 103, 104]
    assert sources["ci_log"].strip() == "log 100"
    assert statuses[0]["state"] == "collected"


def test_handler_tries_older_runs_and_reports_outcomes():
    text = (ROOT / "web_app.py").read_text()
    assert "auto_github_runs" in text
    assert "none was diagnosable" in text
    assert "github_candidates=candidates" in text


def test_abstention_ui_is_clear():
    html = (ROOT / "web/static/index.html").read_text()
    js = (ROOT / "web/static/app.js").read_text()
    assert 'id="abstention-block"' in html
    assert "Abstained — no root cause named" in js
    assert "decision.reason_code" in js
    assert "payload.auto_github_runs" in js
    assert "textContent" in js
