"""The `autorca` command run from an unrelated directory."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POD = ROOT / "evaluation" / "corpus" / "incidents" / "INC-FT015-01" / "pod.json"


def autorca(cwd, *args):
    return subprocess.run([sys.executable, str(ROOT / "autorca.py"), *args],
                          cwd=cwd, capture_output=True, text=True, timeout=60)


def test_analyze_works_outside_the_project(tmp_path):
    shutil.copyfile(POD, tmp_path / "pod.json")
    done = autorca(tmp_path, "analyze", "--k8s-pod", "pod.json", "--format", "json")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["root_cause"]["label"] == "unschedulable_pod"


def test_unknown_command_is_a_usage_error(tmp_path):
    assert autorca(tmp_path, "nope").returncode == 64
