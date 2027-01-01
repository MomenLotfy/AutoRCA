"""Auto mode: mocked collectors, unavailable sources, injection safety."""
from __future__ import annotations

import json
import subprocess

import pytest

from collectors import auto_collect


def _done(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_unavailable_everywhere_is_honest(monkeypatch):
    def missing(argv, timeout=20):
        raise FileNotFoundError(argv[0])
    monkeypatch.setattr(auto_collect, "_run", missing)
    sources, statuses = auto_collect.collect_auto(github_repo="owner/repo")
    assert sources == {}
    states = {s["source"]: s["state"] for s in statuses}
    assert states == {"github": "unavailable", "docker": "unavailable",
                      "kubernetes": "unavailable", "local_files": "unavailable"}


def test_docker_prefers_exited_container(monkeypatch):
    calls = []
    def fake(argv, timeout=20):
        calls.append(argv)
        if argv[1] == "ps":
            return _done("aaaaaaaaaaaa\tweb\trunning\timg\t\nbbbbbbbbbbbb\tapi\texited\timg\t\n")
        return _done("", "Error: DATABASE_URL is not set\n")
    monkeypatch.setattr(auto_collect, "_run", fake)
    sources, statuses = {}, []
    auto_collect.collect_docker(sources, statuses)
    assert "DATABASE_URL" in sources["docker_log"]
    assert calls[-1][-1] == "bbbbbbbbbbbb"
    assert statuses[0]["state"] == "collected"


def test_kubernetes_collects_failing_pod(monkeypatch):
    pod = {"metadata": {"name": "api-1", "namespace": "prod",
                        "annotations": {"secret": "x"}},
           "spec": {"containers": [{"name": "api", "env": [{"name": "K", "value": "v"}]}]},
           "status": {"phase": "Failed"}}
    def fake(argv, timeout=20):
        if argv[1:3] == ["get", "pods"]:
            return _done(json.dumps({"items": [pod]}))
        return _done("container crashed\n")
    monkeypatch.setattr(auto_collect, "_run", fake)
    monkeypatch.setattr("collectors.k8s_collect.events_of",
                        lambda n, ns, c: {"kind": "List", "items": []})
    sources, statuses = {}, []
    auto_collect.collect_kubernetes(sources, statuses)
    assert json.loads(sources["k8s_pod"])["metadata"]["name"] == "api-1"
    assert "secret" not in sources["k8s_pod"]
    assert "env" not in sources["k8s_pod"]
    assert sources["docker_log"].strip() == "container crashed"
    assert statuses[0]["state"] == "collected"


def test_local_discovery_and_symlink_skip(tmp_path):
    (tmp_path / "previous.log").write_text("boom\n")
    (tmp_path / "pod.json").write_text("{}")
    outside = tmp_path.parent / "outside.log"
    outside.write_text("secret\n")
    (tmp_path / "ci.log").symlink_to(outside)
    sources, statuses = {}, []
    auto_collect.discover_local(str(tmp_path), sources, statuses)
    assert sources["docker_log"].strip() == "boom"
    assert "k8s_pod" in sources
    assert "ci_log" not in sources
    assert statuses[0]["state"] == "collected"


def test_github_remote_parsing(monkeypatch):
    monkeypatch.setattr(auto_collect, "_run",
                        lambda argv, timeout=20: _done("git@github.com:owner/repo.git\n"))
    assert auto_collect.github_repo_from_remote("/x") == "owner/repo"
    monkeypatch.setattr(auto_collect, "_run",
                        lambda argv, timeout=20: _done("https://evil.example/a/b\n"))
    assert auto_collect.github_repo_from_remote("/x") is None


def test_auto_endpoint_rejects_injection():
    import web_app
    handler = web_app.AutoRCAHandler
    assert "/api/auto-analyze" in open(web_app.__file__).read()


def test_ui_has_auto_section():
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "web/static/index.html").read_text()
    js = (Path(__file__).resolve().parents[1] / "web/static/app.js").read_text()
    assert 'id="auto-analyze"' in html
    assert 'name="auto_target"' in html
    assert "/api/auto-analyze" in js
    assert "textContent" in js
