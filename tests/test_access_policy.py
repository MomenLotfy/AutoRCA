"""
tests/test_access_policy.py
-----------------------------------------------------------------------------
قايمة اختبارات 5A المعتمدة — ٣١ اختبار، خمس دوال بس (`from_roots`، `roots`،
`root_for`، `open_text`، `open_dir`)، ومفيش أي اختبار لـ`contains()` أو
`open_text_in()` لأنهم خارج نطاق 5A.

كل اختبار هنا على وحدة `access` لوحدها: مفيش web، مفيش CLI، مفيش git.
كلهم بيفشلوا على b47e0d6 (الوحدة مش موجودة → ImportError)، وده شرط القبول
في المواصفات.

البند رقم ٣٢ في الملحق أ (root_for على مسار برّه كل الجذور) **مش** موجود
هنا: مسجّل كبند مقترح محتاج قرار المالك، ومش جزء من الـ٣١.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from access import (
    AccessDenied,
    AccessPolicy,
    AuthorizedDir,
    AuthorizedFile,
    PlatformUnsupported,
    ResourceTooLarge,
)
from access.platform import ensure_supported_platform

REPO_ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 1024


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    directory = tmp_path / "root"
    directory.mkdir()
    return directory


@pytest.fixture()
def policy(root: Path):
    with AccessPolicy.from_roots([str(root)], max_bytes=MAX_BYTES) as built:
        yield built


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


# ١ — البناء: from_roots([]) → ValueError
def test_01_from_roots_rejects_empty_sequence() -> None:
    with pytest.raises(ValueError):
        AccessPolicy.from_roots([], max_bytes=MAX_BYTES)


# ٢ — البناء: جذر مش موجود → ValueError
def test_02_from_roots_rejects_missing_root() -> None:
    with pytest.raises(ValueError):
        AccessPolicy.from_roots(["/nonexistent-autorca-root-5a"], max_bytes=MAX_BYTES)


# ٣ — البناء: جذر من نوع symlink → roots() بترجع المسار الحقيقي
def test_03_symlink_root_is_stored_as_its_real_path(tmp_path: Path) -> None:
    real = tmp_path / "real-root"
    real.mkdir()
    link = tmp_path / "root-link"
    os.symlink(real, link)

    with AccessPolicy.from_roots([str(link)], max_bytes=MAX_BYTES) as policy:
        assert policy.roots() == (os.path.realpath(str(real)),)


# ٤ — فتح سليم: مسار مطلق جوّه الجذر → AuthorizedFile بمحتوى صحيح
def test_04_open_text_returns_content_for_path_inside_root(policy: AccessPolicy, root: Path) -> None:
    target = _write(root / "incident.log", "Traceback: boom\n")
    authorized = policy.open_text(str(target))
    try:
        assert isinstance(authorized, AuthorizedFile)
        assert authorized.content == "Traceback: boom\n"
        assert authorized.root == str(root)
        assert authorized.requested == str(target)
        assert authorized.real_path == str(target)
    finally:
        os.close(authorized.fd)


# ٥ — فتح سليم: الحقول dev/ino/nlink/size مطابقة لـos.stat
def test_05_authorized_file_stat_fields_match_os_stat(policy: AccessPolicy, root: Path) -> None:
    target = _write(root / "fields.log", "abc")
    expected = os.stat(str(target))
    authorized = policy.open_text(str(target))
    try:
        assert authorized.dev == expected.st_dev
        assert authorized.ino == expected.st_ino
        assert authorized.nlink == expected.st_nlink == 1
        assert authorized.size == expected.st_size == 3
        # الـfd مفتوح فعلاً على نفس الـinode.
        assert os.fstat(authorized.fd).st_ino == expected.st_ino
    finally:
        os.close(authorized.fd)


# ٦ — برّه الجذر: مسار مطلق برّه الجذر → AccessDenied
def test_06_absolute_path_outside_root_is_denied(policy: AccessPolicy, tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside.txt", "secret")
    with pytest.raises(AccessDenied):
        policy.open_text(str(outside))


# ٧ — برّه الجذر: مسار نسبي → AccessDenied
def test_07_relative_path_is_denied(policy: AccessPolicy, root: Path) -> None:
    _write(root / "relative.log", "x")
    with pytest.raises(AccessDenied):
        policy.open_text("relative.log")


# ٨ — برّه الجذر: مسار فاضي → AccessDenied
def test_08_empty_path_is_denied(policy: AccessPolicy) -> None:
    with pytest.raises(AccessDenied):
        policy.open_text("")


# ٩ — تلاعب المسار: `..` في مكوّن → رفض
def test_09_dotdot_component_is_rejected(policy: AccessPolicy, root: Path) -> None:
    _write(root / "escape.log", "x")
    with pytest.raises(AccessDenied):
        policy.open_text(f"{root}/../root/escape.log")
    with pytest.raises(AccessDenied):
        policy.root_for(f"{root}/sub/../../etc/passwd")


# ١٠ — تلاعب المسار: `.` كمكوّن → رفض (و`.env` مسموح: النقطة في أول المكوّن مش مشكلة)
def test_10_dot_component_is_rejected_but_dotfiles_are_allowed(
    policy: AccessPolicy, root: Path
) -> None:
    with pytest.raises(AccessDenied):
        policy.open_text(f"{root}/./escape.log")

    dotfile = _write(root / ".env", "TOKEN=not-a-real-secret\n")
    authorized = policy.open_text(str(dotfile))
    try:
        assert authorized.content.startswith("TOKEN=")
    finally:
        os.close(authorized.fd)


# ١١ — تلاعب المسار: مكوّن فاضي (`//`) → رفض
def test_11_empty_component_is_rejected(policy: AccessPolicy, root: Path) -> None:
    _write(root / "double.log", "x")
    with pytest.raises(AccessDenied):
        policy.open_text(f"{root}//double.log")
    with pytest.raises(AccessDenied):
        policy.open_text(f"{root}/double.log/")


# ١٢ — تلاعب المسار: بايت NUL → رفض
def test_12_nul_byte_is_rejected(policy: AccessPolicy, root: Path) -> None:
    _write(root / "nul.log", "x")
    with pytest.raises(AccessDenied):
        policy.open_text(f"{root}/nul.log\x00.png")


# ١٣ — تلاعب المسار: مسار أطول من ٤٠٩٦ → رفض
def test_13_overlong_path_is_rejected(policy: AccessPolicy) -> None:
    with pytest.raises(AccessDenied):
        policy.open_text("/" + ("a" * 4097))


# ١٤ — symlink: لينك لملف برّه الجذر → رفض
def test_14_symlink_to_file_is_rejected(policy: AccessPolicy, root: Path, tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside-secret.txt", "top secret")
    link = root / "link.txt"
    os.symlink(outside, link)
    assert link.is_symlink()
    with pytest.raises(AccessDenied):
        policy.open_text(str(link))


# ١٥ — symlink: لينك لدليل في مكوّن وسطي → رفض
def test_15_symlink_directory_in_middle_component_is_rejected(
    policy: AccessPolicy, root: Path, tmp_path: Path
) -> None:
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    _write(outside_dir / "secret.txt", "top secret")
    os.symlink(outside_dir, root / "linkdir")

    with pytest.raises(AccessDenied):
        policy.open_text(f"{root}/linkdir/secret.txt")


# ١٦ — symlink: لينك متسلسل → رفض
def test_16_symlink_chain_is_rejected(policy: AccessPolicy, root: Path, tmp_path: Path) -> None:
    target = _write(root / "chain-target.txt", "inside")
    first = root / "chain-a"
    second = root / "chain-b"
    os.symlink(target, first)
    os.symlink(first, second)

    with pytest.raises(AccessDenied):
        policy.open_text(str(second))


# ١٧ — hard link: ملف nlink = 2 → رفض (بلا استثناء)
def test_17_hard_link_is_rejected(policy: AccessPolicy, root: Path, tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside-original.txt", "top secret")
    inside_link = root / "hardlink.txt"
    os.link(outside, inside_link)
    assert os.stat(str(inside_link)).st_nlink == 2

    with pytest.raises(AccessDenied):
        policy.open_text(str(inside_link))


# ١٨ — hard link: نفس الملف بعد فك اللينك (nlink = 1) → قبول
def test_18_file_is_accepted_after_hard_link_is_removed(
    policy: AccessPolicy, root: Path, tmp_path: Path
) -> None:
    outside = _write(tmp_path / "outside-original.txt", "top secret")
    inside_link = root / "hardlink.txt"
    os.link(outside, inside_link)

    with pytest.raises(AccessDenied):
        policy.open_text(str(inside_link))

    os.unlink(str(inside_link))
    survivor = _write(root / "survivor.txt", "single link")
    assert os.stat(str(survivor)).st_nlink == 1

    authorized = policy.open_text(str(survivor))
    try:
        assert authorized.content == "single link"
    finally:
        os.close(authorized.fd)


# ١٩ — النوع: دليل عبر open_text → رفض
def test_19_directory_via_open_text_is_rejected(policy: AccessPolicy, root: Path) -> None:
    (root / "subdir").mkdir()
    with pytest.raises(AccessDenied):
        policy.open_text(str(root / "subdir"))


# ٢٠ — النوع: ملف عبر open_dir → رفض
def test_20_file_via_open_dir_is_rejected(policy: AccessPolicy, root: Path) -> None:
    target = _write(root / "plain.txt", "x")
    with pytest.raises(AccessDenied):
        policy.open_dir(str(target))


# ٢١ — النوع: FIFO → رفض
def test_21_fifo_is_rejected(policy: AccessPolicy, root: Path) -> None:
    fifo = root / "pipe.fifo"
    os.mkfifo(str(fifo))
    with pytest.raises(AccessDenied):
        policy.open_text(str(fifo))


# ٢٢ — الحجم: ملف بحجم max_bytes بالظبط → قبول
def test_22_file_at_exact_max_bytes_is_accepted(policy: AccessPolicy, root: Path) -> None:
    target = _write(root / "exact.log", "a" * MAX_BYTES)
    authorized = policy.open_text(str(target))
    try:
        assert len(authorized.content) == MAX_BYTES
    finally:
        os.close(authorized.fd)


# ٢٣ — الحجم: max_bytes + 1 → ResourceTooLarge
def test_23_file_one_byte_over_max_bytes_is_too_large(policy: AccessPolicy, root: Path) -> None:
    target = _write(root / "over.log", "a" * (MAX_BYTES + 1))
    with pytest.raises(ResourceTooLarge):
        policy.open_text(str(target))


# ٢٤ — الحجم: ملف st_size = 0 ومحتواه أكبر من السقف → ResourceTooLarge
# (إثبات إن الفرض بالقراءة الفعلية مش بالـstat: procfs بيقول 0 بايت)
def test_24_zero_stat_size_file_is_bounded_by_the_read(tmp_path: Path) -> None:
    proc_root = os.path.realpath(f"/proc/{os.getpid()}")
    maps = f"{proc_root}/maps"
    if not os.path.exists(maps):
        pytest.skip("procfs is not available on this platform")

    stat_result = os.stat(maps)
    assert stat_result.st_size == 0
    assert stat_result.st_nlink == 1

    with AccessPolicy.from_roots([proc_root], max_bytes=64) as policy:
        with pytest.raises(ResourceTooLarge):
            policy.open_text(maps)


# ٢٥ — العمر: أي استخدام للـfd بعد close() → OSError
def test_25_using_the_fd_after_close_raises(policy: AccessPolicy, root: Path) -> None:
    target = _write(root / "closed.log", "x")
    authorized = policy.open_text(str(target))
    os.close(authorized.fd)
    with pytest.raises(OSError):
        os.read(authorized.fd, 1)


# ٢٦ — العمر: بناء AuthorizedFile/AuthorizedDir برّه الوحدة → رفض
def test_26_authorized_objects_cannot_be_built_outside_the_module() -> None:
    with pytest.raises(TypeError):
        AuthorizedFile(
            root="/tmp", requested="/tmp/x", real_path="/tmp/x",
            fd=0, dev=0, ino=0, nlink=1, size=0, content="",
        )
    with pytest.raises(TypeError):
        AuthorizedFile(
            root="/tmp", requested="/tmp/x", real_path="/tmp/x",
            fd=0, dev=0, ino=0, nlink=1, size=0, content="",
            _token=object(),
        )
    with pytest.raises(TypeError):
        AuthorizedDir(
            root="/tmp", requested="/tmp", real_path="/tmp",
            fd=0, dev=0, ino=0,
        )
    with pytest.raises(TypeError):
        AuthorizedDir(
            root="/tmp", requested="/tmp", real_path="/tmp",
            fd=0, dev=0, ino=0, _token=object(),
        )


# ٢٧ — الجذور: root_for بجذور متداخلة → بيختار الأطول
def test_27_root_for_picks_the_longest_matching_root(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    inner = outer / "inner"
    inner.mkdir(parents=True)
    _write(inner / "deep.log", "x")

    with AccessPolicy.from_roots([str(outer), str(inner)], max_bytes=MAX_BYTES) as policy:
        assert policy.root_for(str(inner / "deep.log")) == str(inner)
        assert policy.root_for(str(outer / "top.log")) == str(outer)


# ٢٨ — الجذور: جذر جوّه جذر، ومسار يخص الاتنين → الأطول
def test_28_path_inside_both_roots_resolves_to_the_nested_one(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    inner = outer / "inner"
    inner.mkdir(parents=True)
    target = _write(inner / "both.log", "from the nested root")

    with AccessPolicy.from_roots([str(inner), str(outer)], max_bytes=MAX_BYTES) as policy:
        assert policy.root_for(str(target)) == str(inner)
        authorized = policy.open_text(str(target))
        try:
            assert authorized.root == str(inner)
            assert authorized.content == "from the nested root"
        finally:
            os.close(authorized.fd)


# ٢٩ — المنصة: ensure_supported_platform على win32 → PlatformUnsupported
def test_29_ensure_supported_platform_rejects_windows() -> None:
    with pytest.raises(PlatformUnsupported) as excinfo:
        ensure_supported_platform("win32")
    assert str(excinfo.value) == (
        "AutoRCA requires Linux (macOS is best-effort). "
        "Windows is not supported in this version."
    )
    assert ensure_supported_platform("linux") == "linux"
    # ماك مسموح (best-effort) — مش رفض.
    assert ensure_supported_platform("darwin") == "darwin"


# ٣٠ — المنصة: استيراد access على win32 ما بيرميش (الرفض عند التهيئة مش عند الاستيراد)
def test_30_importing_access_on_windows_does_not_raise() -> None:
    script = textwrap.dedent(
        """
        import sys
        sys.platform = "win32"
        import access
        from access.platform import ensure_supported_platform
        print("import-ok")
        try:
            ensure_supported_platform()
        except access.PlatformUnsupported:
            print("refused-at-call")
        """
    )
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    assert "import-ok" in completed.stdout
    assert "refused-at-call" in completed.stdout


# ٣١ — الرسالة: كل أسباب الرفض مجمّعة → نفس النوع ونفس النص بالحرف (مفيش oracle)
def test_31_every_denial_reason_shares_one_type_and_one_message(
    root: Path, tmp_path: Path
) -> None:
    inside = _write(root / "present.log", "x")
    outside = _write(tmp_path / "outside.txt", "top secret")
    os.symlink(outside, root / "link.txt")
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    os.symlink(outside_dir, root / "linkdir")
    os.mkfifo(str(root / "pipe.fifo"))
    os.link(outside, root / "hardlink.txt")
    (root / "subdir").mkdir()

    with AccessPolicy.from_roots([str(root)], max_bytes=MAX_BYTES) as policy:
        attempts = {
            "empty": lambda: policy.open_text(""),
            "relative": lambda: policy.open_text("present.log"),
            "outside-root": lambda: policy.open_text(str(outside)),
            "dotdot": lambda: policy.open_text(f"{root}/../root/present.log"),
            "dot": lambda: policy.open_text(f"{root}/./present.log"),
            "empty-component": lambda: policy.open_text(f"{root}//present.log"),
            "nul": lambda: policy.open_text(f"{root}/present.log\x00"),
            "too-long": lambda: policy.open_text("/" + "a" * 4097),
            "missing": lambda: policy.open_text(f"{root}/missing.log"),
            "symlink-file": lambda: policy.open_text(f"{root}/link.txt"),
            "symlink-dir": lambda: policy.open_text(f"{root}/linkdir/secret.txt"),
            "hardlink": lambda: policy.open_text(f"{root}/hardlink.txt"),
            "directory": lambda: policy.open_text(f"{root}/subdir"),
            "fifo": lambda: policy.open_text(f"{root}/pipe.fifo"),
            "dash-prefix": lambda: policy.open_text("-rf"),
        }

        seen = {}
        for label, attempt in attempts.items():
            with pytest.raises(AccessDenied) as excinfo:
                attempt()
            seen[label] = (type(excinfo.value), str(excinfo.value))

    types_seen = {value[0] for value in seen.values()}
    messages_seen = {value[1] for value in seen.values()}
    assert types_seen == {AccessDenied}
    assert messages_seen == {"The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."}
    # الرسالة ما فيها أي مسار ولا اسم ملف (مفيش oracle).
    only_message = messages_seen.pop()
    assert str(root) not in only_message
    assert "present.log" not in only_message
