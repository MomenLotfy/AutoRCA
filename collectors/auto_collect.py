"""Auto evidence collection: GitHub, Docker, Kubernetes, local files.

Read-only only. Every source reports collected/unavailable with an honest
reason; nothing is invented. All subprocesses use argv lists, strict
validation, and timeouts. Logs are capped and stay in memory.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from redaction import redact_text

MAX_LOG_CHARS = 2 * 1024 * 1024
TIMEOUT = 20
_CONTAINER_ID = re.compile(r"[a-f0-9]{12,64}")
_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")
_GITHUB_REMOTE = re.compile(
    r"(?:https://github\.com/|git@github\.com:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$")

# filename -> source field, discovered in the local repo (bounded walk)
_DISCOVER = {
    "previous.log": "docker_log", "docker.log": "docker_log",
    "container.log": "docker_log", "pod.json": "k8s_pod",
    "events.json": "k8s_events", "ci.log": "ci_log",
    "traceback.txt": "traceback", "test-output.txt": "test_output",
}
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


def _run(argv, timeout=TIMEOUT):
    return subprocess.run(argv, capture_output=True, text=True,
                          errors="replace", timeout=timeout)


def _cap(text):
    return redact_text(text[-MAX_LOG_CHARS:])


def _status(source, state, detail):
    return {"source": source, "state": state, "detail": detail}


def github_repo_from_remote(repo_path):
    try:
        done = _run(["git", "-C", str(repo_path), "remote", "get-url", "origin"], 10)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    match = _GITHUB_REMOTE.match(done.stdout.strip())
    return match.group(1) if match else None


def collect_github(repo, sources, statuses):
    from collectors.ci_collect import collect_log_text, list_failed_runs
    try:
        runs = list_failed_runs(repo, limit=5)
    except FileNotFoundError:
        statuses.append(_status("github", "unavailable", "gh is not installed on this server"))
        return
    except Exception:
        statuses.append(_status("github", "unavailable", "gh could not list runs (check gh auth login and repository)"))
        return
    if not runs:
        statuses.append(_status("github", "unavailable", "no recent failed runs"))
        return
    run_id = runs[0].get("run_id")
    try:
        conclusion, log_text = collect_log_text(repo, run_id)
    except Exception:
        statuses.append(_status("github", "unavailable", "gh could not collect the latest failed run log"))
        return
    if not log_text.strip():
        statuses.append(_status("github", "unavailable", "latest failed run produced no log"))
        return
    sources["ci_log"] = _cap(log_text)
    statuses.append(_status("github", "collected",
                            f"latest failed run {run_id} ({conclusion})"))


def collect_docker(sources, statuses):
    try:
        done = _run(["docker", "ps", "-a", "--format",
                     "{{.ID}} {{.Names}} {{.State}}"])
    except FileNotFoundError:
        statuses.append(_status("docker", "unavailable", "docker is not installed on this server"))
        return
    except subprocess.TimeoutExpired:
        statuses.append(_status("docker", "unavailable", "docker did not answer in time"))
        return
    if done.returncode != 0:
        statuses.append(_status("docker", "unavailable", "docker daemon is not reachable"))
        return
    containers = []
    for line in done.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and _CONTAINER_ID.fullmatch(parts[0]):
            containers.append((parts[0], parts[1], parts[2]))
    if not containers:
        statuses.append(_status("docker", "unavailable", "no containers on this machine"))
        return
    # Prefer a stopped/exited container: that is where failures live.
    chosen = next((c for c in containers if c[2] != "running"), containers[0])
    try:
        logs = _run(["docker", "logs", "--tail", "500", chosen[0]])
    except subprocess.TimeoutExpired:
        statuses.append(_status("docker", "unavailable", "docker logs timed out"))
        return
    text = (logs.stdout or "") + (logs.stderr or "")
    if not text.strip():
        statuses.append(_status("docker", "unavailable",
                                f"container {chosen[1]} produced no logs"))
        return
    if "docker_log" in sources:
        statuses.append(_status("docker", "unavailable",
                                "docker log already supplied by another source"))
        return
    sources["docker_log"] = _cap(text)
    statuses.append(_status("docker", "collected",
                            f"logs of container {chosen[1]} ({chosen[2]})"))


def collect_kubernetes(sources, statuses):
    try:
        done = _run(["kubectl", "get", "pods", "-A", "-o", "json"])
    except FileNotFoundError:
        statuses.append(_status("kubernetes", "unavailable", "kubectl is not installed on this server"))
        return
    except subprocess.TimeoutExpired:
        statuses.append(_status("kubernetes", "unavailable", "kubectl did not answer in time"))
        return
    if done.returncode != 0:
        statuses.append(_status("kubernetes", "unavailable",
                                "no reachable cluster in the current kubectl context"))
        return
    try:
        items = json.loads(done.stdout).get("items", [])
    except ValueError:
        statuses.append(_status("kubernetes", "unavailable", "kubectl returned unreadable output"))
        return
    if not items:
        statuses.append(_status("kubernetes", "unavailable", "no pods in the current context"))
        return
    def failing(pod):
        phase = (pod.get("status") or {}).get("phase")
        return phase in {"Failed", "Pending", "Unknown"}
    pod = next((p for p in items if failing(p)), items[0])
    meta = pod.get("metadata") or {}
    name, namespace = meta.get("name", ""), meta.get("namespace", "default")
    if not (_NAME.fullmatch(name) and _NAME.fullmatch(namespace)):
        statuses.append(_status("kubernetes", "unavailable", "pod identity failed validation"))
        return
    from collectors.k8s_collect import events_of, sanitize
    sources["k8s_pod"] = json.dumps(sanitize(pod))
    try:
        sources["k8s_events"] = json.dumps(events_of(name, namespace, None))
    except Exception:
        pass
    detail = f"pod {namespace}/{name}"
    try:
        logs = _run(["kubectl", "logs", name, f"--namespace={namespace}",
                     "--previous", "--tail=500"])
        if logs.returncode != 0 or not logs.stdout.strip():
            logs = _run(["kubectl", "logs", name, f"--namespace={namespace}",
                         "--tail=500"])
        if logs.returncode == 0 and logs.stdout.strip() and "docker_log" not in sources:
            sources["docker_log"] = _cap(logs.stdout)
            detail += " with logs"
    except subprocess.TimeoutExpired:
        pass
    statuses.append(_status("kubernetes", "collected", detail))


def discover_local(repo_path, sources, statuses):
    root = Path(repo_path)
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).relative_to(root).parts)
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        if depth >= 3:
            dirnames[:] = []
        for filename in filenames:
            field = _DISCOVER.get(filename)
            if field and field not in sources:
                path = Path(dirpath) / filename
                try:
                    if path.is_symlink() or path.stat().st_size > MAX_LOG_CHARS:
                        continue
                    sources[field] = _cap(path.read_text(encoding="utf-8", errors="replace"))
                    found.append(filename)
                except OSError:
                    continue
    if found:
        statuses.append(_status("local_files", "collected",
                                "evidence files: " + ", ".join(sorted(found)[:8])))
    else:
        statuses.append(_status("local_files", "unavailable",
                                "no known evidence files in the repository"))


def collect_auto(github_repo=None, local_repo=None):
    """Collect every available source. Returns (sources, statuses)."""
    sources, statuses = {}, []
    repo = github_repo
    if local_repo and not repo:
        repo = github_repo_from_remote(local_repo)
    if repo:
        collect_github(repo, sources, statuses)
    else:
        statuses.append(_status("github", "unavailable",
                                "no GitHub repository given or found in git remote"))
    collect_docker(sources, statuses)
    collect_kubernetes(sources, statuses)
    if local_repo:
        discover_local(local_repo, sources, statuses)
    else:
        statuses.append(_status("local_files", "unavailable",
                                "no local repository path given"))
    return sources, statuses
