"""The `autorca` command: usable from any directory.

    autorca k8s <pod> -n <namespace>
    autorca ci <run-id|run-url> [--repo owner/name]
    autorca drift --declared deployment.yaml --live -n production
    autorca analyze --k8s-pod pod.json
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

FILE_FLAGS = ("--traceback", "--docker-log", "--docker-events", "--kernel-log",
              "--k8s-pod", "--k8s-events", "--ci-log")
USAGE = "usage: autorca {k8s <pod> [-n NAMESPACE] | ci <run-id|run-url> [--repo owner/name] | drift --declared FILE (--actual FILE | --live) [options] | analyze [options] | report [--days N] | remember --resolution TEXT}  (add --help for options)"


def analyze_argv(args: list) -> list:
    """Without --repo, analyze the given files only: no code diff."""
    argv, folders, expect_file = ["analyze"], [], False
    for arg in args:
        flag, sep, value = arg.partition("=")
        if expect_file or (sep and flag in FILE_FLAGS):
            path = Path(value if sep else arg).absolute()
            folders.append(path.parent)
            arg, expect_file = (f"{flag}={path}" if sep else str(path)), False
        elif flag in FILE_FLAGS:
            expect_file = True
        argv.append(arg)
    given = {a.partition("=")[0] for a in args}
    if "--repo" not in given:
        argv += [f"--repo={ROOT}", "--no-diff", f"--allow-root={ROOT}"]
        argv += [f"--allow-root={folder}" for folder in dict.fromkeys(folders)]
    if "--environment" not in given:
        argv.append("--environment=production")
    return argv


def run(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["k8s"]:
        from collectors.k8s_collect import run as collect
        return collect(argv[1:])
    if argv[:1] == ["ci"]:
        from collectors.ci_collect import run as collect_ci
        return collect_ci(argv[1:])
    if argv[:1] == ["drift"]:
        from collectors.drift_collect import run as drift
        return drift(argv[1:])
    if argv[:1] == ["--version"]:
        from cli.main import main
        return main(["--version"])
    if argv[:1] in (["report"], ["remember"]):
        from cli.main import main
        return main(argv)
    if argv[:1] == ["analyze"]:
        from cli.main import main
        return main(analyze_argv(argv[1:]))
    print(USAGE, file=sys.stderr)
    return 0 if argv[:1] in (["-h"], ["--help"]) else 64


if __name__ == "__main__":
    sys.exit(run())
