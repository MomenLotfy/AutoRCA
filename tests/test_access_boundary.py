"""
tests/test_access_boundary.py
-----------------------------------------------------------------------------
حدود طبقة الوصول (5E — اختبار بنيوي مستقل عن اختبارات الوحدة):

1) مفيش فتح ملفات بنفسه برّه قايمة مسموحة صريحة. القايمة دي ثابتة هنا، فأي
   إضافة محتاجة تعديل مقصود في الاختبار (يعني هتبان في الـdiff).
2) المحرك الحتمي (engine/، extractors/، evidence/، rules/، pipeline.py)
   ما بيعرفش حاجة عن `access` ولا عن نظام الملفات.

الاستثناءات الموثقة (كلها موجودة قبل Sprint 5 ومش بيانات مستخدم):
  * config/, evaluation/, validation/, llm/openai_client.py, tests/ — زي
    ما المواصفات بتسمح.
  * collectors/git_collector.py — subprocess لتشغيل git (5D).
  * web_app.py — os.open على ملف التوكن فقط (5B/5E).
  * web/history.py — مخزن سجل التحقيقات الاختياري فقط (Wave 4c):
    append/read/prune لملف JSONL الخاص به تحت AUTORCA_HISTORY_DIR
    بصلاحيات 0600، وسجلات ملخصة منقّاة فقط.
  * pipeline.py — قراءة ملفات الإعداد الثابتة (rules/taxonomy). الملف ده
    ممنوع يتغير في Sprint 5 (المواصفات §5.2)، فبيتسجل كاستثناء معروف بدل
    ما يتعدل.
  * real_scenarios.py — سيناريوهات اختبار بتشغّل تطبيقات حقيقية.
  * lab/perf_measure.py — قياسات أداء بيشغّلها المالك فقط (Wave 5b):
    بيقرأ الـcorpus والريبو، وبيكتب ملفات مؤقتة فقط، من غير شبكة
    ومن غير LLM.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# مسارات مسموح لها تفتح ملفات/تشغّل عمليات، مع السبب.
ALLOWED_PREFIXES = {
    "access/": "طبقة الوصول نفسها",
    "config/": "تحميل إعدادات ثابتة (مسموح في المواصفات)",
    "evaluation/": "بوابة التقييم والـcorpus (مسموح في المواصفات)",
    "validation/": "مخططات التحقق (مسموح في المواصفات)",
    "tests/": "الاختبارات (مسموح في المواصفات)",
}
ALLOWED_FILES = {
    "collectors/auto_collect.py": "auto mode read-only collection only: gh latest failed run, docker ps/logs, kubectl get pods/logs/events, bounded local evidence discovery; argv only, strict validation, timeouts and caps, no token read or stored, writes nothing",
    "collectors/k8s_collect.py": "read-only kubectl (get, logs) and writes the sanitized evidence",
    "collectors/ci_collect.py": "read-only gh run view/list (status, failed logs, recent failed runs for the web UI) and writes the redacted ci_log evidence; strict owner/repo/run validation, argv only, no token read or stored",
    "collectors/drift_collect.py": "pre-deploy drift: reads declared/actual files via AccessPolicy only, optional read-only kubectl get (workloads/services as JSON, Secret/ConfigMap existence via -o name so no secret value reaches the process); writes nothing",
    "integrations/run_ci.py": "writes the report and CI outputs only; reads no input",
    "integrations/pr_comment.py": "opt-in PR diagnosis comment only: gh api list/create/update of its own marked comment; token stays in gh environment, never read or stored",
    "llm/openai_client.py": "عميل الموديل (مسموح في المواصفات)",
    "collectors/git_collector.py": "subprocess لتشغيل git (5D)",
    "web_app.py": "os.open على ملف التوكن فقط (5B); metrics via reporting.metrics.record_analysis only, no file access of its own (metrics wave 2)",
    "web/history.py": "opt-in redacted investigation history store only (Wave 4c): append/read/prune its own JSONL under AUTORCA_HISTORY_DIR, 0600",
    "reporting/metrics.py": "opt-in local diagnosis metrics only: append/read its own whitelisted JSONL under AUTORCA_METRICS_DIR, 0600; no raw evidence, paths or secrets",
    "reporting/incident_memory.py": "opt-in local incident memory only: append/read its own whitelisted fingerprint JSONL under AUTORCA_MEMORY_DIR, 0600; key evidence names and redacted owner resolution only, no raw evidence, paths or secrets",
    "pipeline.py": "قراءة ملفات الإعداد الثابتة — ممنوع يتغير (§5.2)",
    "real_scenarios.py": "سجل السيناريوهات: subprocess لتشغيل تطبيقات الاختبار",
    "lab/perf_measure.py": "owner-run performance measurement only (Wave 5b): reads corpus/repo, writes temp files only, no network/LLM",
}

FORBIDDEN_IMPORTS = {"access", "os", "pathlib", "subprocess"}


def _python_files():
    for path in sorted(REPO_ROOT.rglob("*.py")):
        relative = path.relative_to(REPO_ROOT).as_posix()
        if any(part.startswith(".") for part in path.parts):
            continue
        yield relative, path


def _is_allowed(relative: str) -> bool:
    if relative in ALLOWED_FILES:
        return True
    return any(relative.startswith(prefix) for prefix in ALLOWED_PREFIXES)


# وحدات وأسماء بتفتح/تقرأ ملفات أو تشغّل عمليات.
_MODULE_CALLS = {
    "os": {
        "open", "read", "readv", "pread", "sendfile", "scandir", "listdir", "walk",
        "stat", "lstat", "popen", "readlink", "fdopen", "system",
    },
    "shutil": {"copyfile", "copy", "copy2", "copyfileobj", "copytree", "move", "rmtree"},
    "io": {"open"},
    "codecs": {"open"},
    "subprocess": {
        "run", "Popen", "check_output", "call", "check_call",
        "getoutput", "getstatusoutput",
    },
    "glob": {"glob", "iglob"},
    "fileinput": {"input", "FileInput"},
    "mmap": {"mmap"},
}
_IMPORT_FROM = {
    "os": {"open", "read", "scandir", "listdir", "walk", "stat", "lstat", "popen", "readlink"},
    "shutil": {"copyfile", "copy", "copy2", "copyfileobj", "copytree", "move", "rmtree"},
    "io": {"open"},
    "codecs": {"open"},
    "subprocess": {"run", "Popen", "check_output", "call", "check_call", "getoutput"},
    "glob": {"glob", "iglob"},
    "fileinput": {"input", "FileInput"},
    "mmap": {"mmap"},
}

# دوال على أي كائن (Path وغيره) بتقرأ أو تفتح أو تعدّد.
_ANY_RECEIVER_ATTRS = {
    "read_text", "read_bytes", "write_text", "write_bytes",
    "iterdir", "glob", "rglob", "open", "readlink",
}
_BARE_NAMES = {"open"}


def _file_operations(tree: ast.AST) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            for alias in node.names:
                if alias.name in _IMPORT_FROM.get(root, set()):
                    found.append((f"from {root} import {alias.name}", node.lineno))
            continue
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in _BARE_NAMES:
            found.append((func.id, node.lineno))
        elif isinstance(func, ast.Attribute):
            receiver = func.value
            if isinstance(receiver, ast.Name) and func.attr in _MODULE_CALLS.get(receiver.id, set()):
                found.append((f"{receiver.id}.{func.attr}", node.lineno))
            elif func.attr in _ANY_RECEIVER_ATTRS:
                found.append((f"obj.{func.attr}", node.lineno))
    return found


def scan_repository() -> list[str]:
    """كل مخالفات الحدود في المستودع. نفس الدالة اللي بيستخدمها الاختبار الرئيسي."""
    offences = []
    for relative, path in _python_files():
        if _is_allowed(relative):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for kind, line in _file_operations(tree):
            offences.append(f"{relative}:{line} {kind}")
    return offences


def test_only_allowed_modules_touch_the_filesystem():
    offences = scan_repository()
    assert offences == [], (
        "فتح ملفات/تشغيل عمليات برّه طبقة الوصول أو القايمة المسموحة: "
        + ", ".join(offences)
    )


# =============================================================================
# اختبار مستقل لكل شكل من الأشكال اللي عدّت قبل التوسيع.
# كل واحد بيدخل تجاوزًا حقيقيًا في وحدة جديدة في جذر المستودع (مش في مسار
# مسموح)، ويتأكد إن فحص الحدود بيسقط، وبعدها بيحذف الملف ويتأكد إن الشجرة
# رجعت نضيفة.
# =============================================================================
PROBE_MODULE = "autorca_boundary_probe.py"


def _probe_detects(source: str, expected_kind: str) -> None:
    probe = REPO_ROOT / PROBE_MODULE
    assert not probe.exists(), "ملف التحقق المؤقت موجود من تشغيل سابق"
    try:
        probe.write_text(source, encoding="utf-8")
        offences = scan_repository()
        assert any(
            offence.startswith(f"{PROBE_MODULE}:") and expected_kind in offence
            for offence in offences
        ), f"{expected_kind} ما اتلقطش: {offences}"
    finally:
        probe.unlink(missing_ok=True)
    assert not probe.exists(), "ملف التحقق المؤقت ما اتحذفش"
    assert scan_repository() == [], "المستودع ما رجعش نضيف بعد حذف ملف التحقق"


def test_boundary_fails_on_os_popen():
    _probe_detects(
        'import os\n\n\ndef probe():\n    return os.popen("cat /etc/passwd").read()\n',
        "os.popen",
    )


def test_boundary_fails_on_glob_glob():
    _probe_detects(
        'import glob\n\n\ndef probe():\n    return glob.glob("/etc/*")\n',
        "glob.glob",
    )


def test_boundary_fails_on_path_iterdir():
    _probe_detects(
        'from pathlib import Path\n\n\ndef probe():\n    return list(Path("/etc").iterdir())\n',
        "obj.iterdir",
    )


def test_boundary_fails_on_mmap_mmap():
    _probe_detects(
        "import mmap\n\n\ndef probe():\n    return mmap.mmap(0, 1)\n",
        "mmap.mmap",
    )


def test_boundary_fails_on_fileinput_input():
    _probe_detects(
        'import fileinput\n\n\ndef probe():\n    return list(fileinput.input(["/etc/hostname"]))\n',
        "fileinput.input",
    )


def test_boundary_fails_on_os_readlink():
    _probe_detects(
        'import os\n\n\ndef probe():\n    return os.readlink("/proc/self/exe")\n',
        "os.readlink",
    )


def _imports(tree: ast.AST) -> set[str]:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.add(node.module.split(".")[0])
    return names


def test_deterministic_engine_does_not_know_about_the_filesystem():
    targets = ["engine", "extractors", "evidence", "rules"]
    modules = [path for name in targets for path in sorted((REPO_ROOT / name).rglob("*.py"))]
    modules.append(REPO_ROOT / "pipeline.py")

    offences = []
    for path in modules:
        relative = path.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = _imports(tree) & FORBIDDEN_IMPORTS
        if "access" in imported:
            offences.append(f"{relative} imports access")
        if relative != "pipeline.py" and imported - {"access"}:
            offences.append(f"{relative} imports {sorted(imported - {'access'})}")
    assert offences == [], "المحرك الحتمي عرف حاجة عن الملفات: " + ", ".join(offences)


def test_pipeline_does_not_import_the_access_layer():
    tree = ast.parse((REPO_ROOT / "pipeline.py").read_text(encoding="utf-8"))
    assert "access" not in _imports(tree)


def test_no_new_root_for_helper_was_added():
    """الواجهة خمس دوال بس: مفيش contains() ولا open_text_in()."""
    from access import AccessPolicy

    public = {name for name in dir(AccessPolicy) if not name.startswith("_")}
    assert public == {"from_roots", "roots", "root_for", "open_text", "open_dir"}


def test_the_boundary_checker_catches_the_evasions_that_slipped_past_before():
    """
    الاختبار ده بيختبر الفاحص نفسه: الأشكال اللي عدّت قبل التوسيع
    (shutil.copyfile، os.scandir، from subprocess import run) لازم تتلقط.
    """
    import textwrap

    source = textwrap.dedent(
        """
        import fileinput
        import glob
        import mmap
        import os
        import shutil
        from pathlib import Path
        from subprocess import run

        def sneaky(path, target):
            shutil.copyfile(path, target)
            for entry in os.scandir(path):
                pass
            run(["ls"])
            with open(path) as handle:
                return handle.read()
            os.popen("cat /etc/passwd")
            glob.glob("/etc/*")
            Path("/etc").iterdir()
            mmap.mmap(0, 1)
            fileinput.input([path])
            os.readlink("/proc/self/exe")
        """
    )
    found = {kind for kind, _line in _file_operations(ast.parse(source))}
    assert "from subprocess import run" in found
    assert "shutil.copyfile" in found
    assert "os.scandir" in found
    assert "open" in found
    assert "os.popen" in found
    assert "glob.glob" in found
    assert "obj.iterdir" in found
    assert "mmap.mmap" in found
    assert "fileinput.input" in found
    assert "os.readlink" in found
