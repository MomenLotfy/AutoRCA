"""The collector against a kubectl stand-in that replays the real kind recording."""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from collectors import k8s_collect

ROOT = Path(__file__).resolve().parents[1]
POD = ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT011-03" / "pod.json"


def fake_kubectl(tmp_path, monkeypatch, pod_text):
    (tmp_path / "pod").write_text(pod_text)
    script = tmp_path / "kubectl"
    script.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"open({str(tmp_path / 'calls')!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"print(open({str(tmp_path / 'pod')!r}).read() if sys.argv[1] == 'get' else 'starting')\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")


def test_collects_read_only_sanitizes_and_diagnoses(tmp_path, monkeypatch, capsys):
    pod = json.loads(POD.read_text())
    pod["spec"]["containers"][0]["env"] = [{"name": "PASSWORD", "value": "hunter2-not-real"}]
    fake_kubectl(tmp_path, monkeypatch, json.dumps(pod))
    out = tmp_path / "evidence"
    assert k8s_collect.run(["oom", "--format", "json", "--out", str(out)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "diagnosed"
    assert "hunter2" not in (out / "pod.json").read_text()
    verbs = {line.split()[0] for line in (tmp_path / "calls").read_text().splitlines()}
    assert verbs == {"get", "logs"}


@pytest.mark.parametrize("name", ["--all", "a b", "A;rm"])
def test_option_like_names_are_refused(name):
    with pytest.raises(SystemExit):
        k8s_collect.run(["--", name])
