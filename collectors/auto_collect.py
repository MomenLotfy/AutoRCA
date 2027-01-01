"""Auto evidence collection: GitHub, Docker, Kubernetes, local files.

Read-only only. Every source reports collected/unavailable with an honest
reason; nothing is invented. All subprocesses use argv lists, strict
validation, and timeouts. Logs are capped and stay in memory.

Project relevance: when a project hint is known (repository name), Docker
containers and Kubernetes pods are only collected when they look related
to that project (name, image, namespace, or labels). Unrelated workloads
are reported honestly as unavailable instead of being diagnosed as if
they belonged to the project.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

from redaction import redact_text

MAX_LOG_CHARS = 2 * 1024 * 1024
TIMEOUT = 20
MAX_GITHUB_RUNS = 5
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


def _norm(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")


def project_hint(github_repo=None, local_repo=None):
    """Repository name used to judge workload relevance, or None."""
    if github_repo and "/" in github_repo:
        return _norm(github_repo.rsplit("/", 1)[-1]) or None
    if local_repo:
        return _norm(Path(local_repo).name) or None
    return None


def _related(project, *texts):
    if not project:
        return True
    haystack = "-".join(_norm(t) for t in texts if t)
    return project in haystack


def github_repo_from_remote(repo_path):
    try:
        done = _run(["git", "-C", str(repo_path), "remote", "get-url", "origin"], 10)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    match = _GITHUB_REMOTE.match(done.stdout.strip())
    return match.group(1) if match else None


def collect_github(repo, sources, statuses, candidates=None, budget_seconds=120):
    """Collect the latest failed run; optionally list older candidates.

    When `candidates` is a list, every tried run (up to MAX_GITHUB_RUNS)
    is appended as {"run_id", "conclusion", "log"} so the caller can try
    older runs until one is diagnosable.
    """
    from collectors.ci_collect import collect_log_text, list_failed_runs
    try:
        runs = list_failed_runs(repo, limit=MAX_GITHUB_RUNS, timeout=min(30, budget_seconds))
    except FileNotFoundError:
        statuses.append(_status("github", "unavailable", "gh is not installed on this server"))
        return
    except Exception:
        statuses.append(_status("github", "unavailable", "gh could not list runs (check gh auth login and repository)"))
        return
    if not runs:
        statuses.append(_status("github", "unavailable", "no recent failed runs"))
        return
    collected = []
    for run in runs[:MAX_GITHUB_RUNS]:
        run_id = run.get("run_id")
        try:
            conclusion, log_text = collect_log_text(
                repo, run_id, timeout=budget_seconds)
        except Exception:
            continue
        if not log_text.strip():
            continue
        collected.append({"run_id": run_id, "conclusion": conclusion,
                          "log": _cap(log_text)})
        if candidates is None:
            break
    if not collected:
        statuses.append(_status("github", "unavailable", "failed runs produced no collectable log"))
        return
    if candidates is not None:
        candidates.extend(collected)
    first = collected[0]
    sources["ci_log"] = first["log"]
    statuses.append(_status(
        "github", "collected",
        f"latest failed run {first['run_id']} ({first['conclusion']}); "
        f"{len(collected)} recent failed run(s) available to try"))


def collect_docker(sources, statuses, project=None, timeout=TIMEOUT):
    try:
        done = _run(["docker", "ps", "-a", "--format",
                     "{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Image}}\t{{.Labels}}"], timeout=timeout)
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
        parts = line.split("\t")
        if len(parts) >= 3 and _CONTAINER_ID.fullmatch(parts[0]):
            containers.append({
                "id": parts[0], "name": parts[1], "state": parts[2],
                "image": parts[3] if len(parts) > 3 else "",
                "labels": parts[4] if len(parts) > 4 else "",
            })
    if not containers:
        statuses.append(_status("docker", "unavailable", "no containers on this machine"))
        return
    related = [c for c in containers
               if _related(project, c["name"], c["image"], c["labels"])]
    if project and not related:
        statuses.append(_status(
            "docker", "unavailable",
            f"no container related to project '{project}' "
            f"({len(containers)} unrelated container(s) ignored)"))
        return
    pool = related or containers
    # Prefer a stopped/exited container: that is where failures live.
    chosen = next((c for c in pool if c["state"] != "running"), pool[0])
    try:
        logs = _run(["docker", "logs", "--tail", "500", chosen["id"]], timeout=timeout)
    except subprocess.TimeoutExpired:
        statuses.append(_status("docker", "unavailable", "docker logs timed out"))
        return
    text = (logs.stdout or "") + (logs.stderr or "")
    if not text.strip():
        statuses.append(_status("docker", "unavailable",
                                f"container {chosen['name']} produced no logs"))
        return
    if "docker_log" in sources:
        statuses.append(_status("docker", "unavailable",
                                "docker log already supplied by another source"))
        return
    sources["docker_log"] = _cap(text)
    relation = f" related to '{project}'" if project else ""
    statuses.append(_status("docker", "collected",
                            f"logs of container {chosen['name']} ({chosen['state']}){relation}"))


def collect_kubernetes(sources, statuses, project=None, timeout=TIMEOUT):
    try:
        done = _run(["kubectl", "get", "pods", "-A", "-o", "json"], timeout=timeout)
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

    def pod_related(pod):
        meta = pod.get("metadata") or {}
        labels = meta.get("labels") or {}
        label_text = " ".join(f"{k}={v}" for k, v in labels.items())
        images = " ".join(
            str(c.get("image", ""))
            for c in ((pod.get("spec") or {}).get("containers") or []))
        return _related(project, meta.get("name", ""), meta.get("namespace", ""),
                        label_text, images)

    related = [p for p in items if pod_related(p)]
    if project and not related:
        statuses.append(_status(
            "kubernetes", "unavailable",
            f"no pod related to project '{project}' "
            f"({len(items)} unrelated pod(s) ignored)"))
        return
    pool = related or items
    pod = next((p for p in pool if failing(p)), pool[0])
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
    relation = f" related to '{project}'" if project else ""
    detail = f"pod {namespace}/{name}{relation}"
    try:
        logs = _run(["kubectl", "logs", name, f"--namespace={namespace}",
                     "--previous", "--tail=500"], timeout=timeout)
        if logs.returncode != 0 or not logs.stdout.strip():
            logs = _run(["kubectl", "logs", name, f"--namespace={namespace}",
                         "--tail=500"], timeout=timeout)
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


def collect_auto(github_repo=None, local_repo=None, github_candidates=None, budget_seconds=120):
    """Collect every available source within an overall budget.

    Returns (sources, statuses); sources not reached before the
    budget runs out report unavailable with that reason.
    """
    sources, statuses = {}, []
    deadline = time.monotonic() + budget_seconds
    def left():
        return deadline - time.monotonic()
    repo = github_repo
    if local_repo and not repo:
        repo = github_repo_from_remote(local_repo)
    project = project_hint(github_repo=repo, local_repo=local_repo)
    if repo and left() > 0:
        collect_github(repo, sources, statuses, candidates=github_candidates, budget_seconds=left())
    elif repo:
        statuses.append(_status("github", "unavailable", "auto collect budget exhausted"))
    else:
        statuses.append(_status("github", "unavailable",
                                "no GitHub repository given or found in git remote"))
    if left() > 0:
        collect_docker(sources, statuses, project=project, timeout=min(TIMEOUT, left()))
    else:
        statuses.append(_status("docker", "unavailable", "auto collect budget exhausted"))
    if left() > 0:
        collect_kubernetes(sources, statuses, project=project, timeout=min(TIMEOUT, left()))
    else:
        statuses.append(_status("kubernetes", "unavailable", "auto collect budget exhausted"))
    if local_repo and left() > 0:
        discover_local(local_repo, sources, statuses)
    elif local_repo:
        statuses.append(_status("local_files", "unavailable", "auto collect budget exhausted"))
    else:
        statuses.append(_status("local_files", "unavailable",
                                "no local repository path given"))
    return sources, statuses
