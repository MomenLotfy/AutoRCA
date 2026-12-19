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
  * pipeline.py — قراءة ملفات الإعداد الثابتة (rules/taxonomy). الملف ده
    ممنوع يتغير في Sprint 5 (المواصفات §5.2)، فبيتسجل كاستثناء معروف بدل
    ما يتعدل.
  * real_scenarios.py — سيناريوهات اختبار بتشغّل تطبيقات حقيقية.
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
    "llm/openai_client.py": "عميل الموديل (مسموح في المواصفات)",
    "collectors/git_collector.py": "subprocess لتشغيل git (5D)",
    "web_app.py": "os.open على ملف التوكن فقط (5B)",
    "pipeline.py": "قراءة ملفات الإعداد الثابتة — ممنوع يتغير (§5.2)",
    "real_scenarios.py": "سجل السيناريوهات: subprocess لتشغيل تطبيقات الاختبار",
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


def _file_operations(tree: ast.AST) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "open":
            found.append(("open", node.lineno))
        elif isinstance(func, ast.Attribute) and func.attr in {"read_text", "read_bytes"}:
            found.append((f"path.{func.attr}", node.lineno))
        elif isinstance(func, ast.Attribute) and func.attr == "open":
            receiver = func.value
            if isinstance(receiver, ast.Name) and receiver.id == "os":
                found.append(("os.open", node.lineno))
            else:
                found.append(("path.open", node.lineno))
        elif isinstance(func, ast.Attribute) and func.attr in {"run", "Popen", "check_output", "call"}:
            if isinstance(func.value, ast.Name) and func.value.id == "subprocess":
                found.append(("subprocess", node.lineno))
    return found


def test_only_allowed_modules_touch_the_filesystem():
    offences = []
    for relative, path in _python_files():
        if _is_allowed(relative):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for kind, line in _file_operations(tree):
            offences.append(f"{relative}:{line} {kind}")
    assert offences == [], (
        "فتح ملفات/تشغيل عمليات برّه طبقة الوصول أو القايمة المسموحة: "
        + ", ".join(offences)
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
