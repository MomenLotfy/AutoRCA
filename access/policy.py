"""
access/policy.py
-----------------------------------------------------------------------------
`AccessPolicy` — نقطة القراءة الوحيدة للملفات في AutoRCA.

الواجهة العامة خمس دوال بس (مقفولة):

    AccessPolicy.from_roots(roots, *, max_bytes) -> AccessPolicy
    policy.roots() -> tuple[RootId, ...]
    policy.root_for(requested) -> RootId
    policy.open_text(requested) -> AuthorizedFile
    policy.open_dir(requested) -> AuthorizedDir

مفيش `contains()` ولا `open_text_in()` ولا أي دالة تانية. أي إضافة محتاجة
مواصفة واعتماد مستقلين.

آلية الأمان:
  * فتح الجذر مرة واحدة عند البناء (O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC).
  * حل مكوّن بمكوّن من fd الجذر: كل مكوّن بـ O_NOFOLLOW (O_PATH للمكوّنات
    الوسطية، O_RDONLY للمكوّن الأخير) — مفيش اعتماد على فحص نصي للمسار.
  * الفحص على الـfd نفسه (fstat) بعد الفتح: نوع، جهاز، عدد اللينكات، الحجم.
  * القراءة من نفس الـfd اللي اتعمل عليه الفحص، بسقف فعلي — مش من فتح تاني
    بالاسم. ده اللي بيقفل نافذة TOCTOU.
  * `Path.resolve()` مش مستخدمة كضمان أمني في أي مكان.

الحدود: طول مسار 4096، وسقف قراءة `max_bytes` (سقف صلب 64 MB).
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import errno
import os
import stat
from typing import Dict, List, Sequence

from .errors import AccessDenied, ResourceTooLarge
from .types import AuthorizedDir, AuthorizedFile, RootId, _ISSUER_TOKEN

# أقصى طول مسار مقبول (بايت في PATH_MAX على لينكس).
MAX_PATH_LENGTH = 4096

# السقف الصلب لحجم الملف — مفيش إعداد بيتجاوزه (المواصفات §٣.٤).
HARD_MAX_BYTES = 64 * 1024 * 1024

# حجم قطعة القراءة. مش بيفرق في الضمانة، بس بيمنع تخصيص كبير مرة واحدة.
_READ_CHUNK = 64 * 1024

# O_PATH مش موجود على ماك. على لينكس هو اللي بيدي فتح مكوّنات وسطية بدون
# قراءة؛ على ماك بنستخدم O_RDONLY|O_NOFOLLOW كبديل (نفس منع اللينك).
_O_PATH = getattr(os, "O_PATH", 0)

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _errno_name(exc: OSError) -> str:
    """اسم errno للسجل الداخلي فقط (مش بيرجع للمستخدم)."""
    if exc.errno is None:
        return "OSError"
    return errno.errorcode.get(exc.errno, "OSError")


class AccessPolicy:
    """
    سياسة وصول مبنية على جذور مسموحة صريحة.

    الجذور بتتخزن بمسارها الحقيقي (realpath)، والـfd بتاع كل جذر بيفضل
    مفتوح طول عمر السياسة. استخدم `with AccessPolicy.from_roots(...)` عشان
    الجذور تتقفل، أو اتركها مفتوحة طول عمر العملية.
    """

    __slots__ = ("_roots", "_root_fds", "_root_devs", "_max_bytes", "_selection_order")

    def __init__(
        self,
        roots: Sequence[RootId],
        root_fds: Dict[RootId, int],
        root_devs: Dict[RootId, int],
        max_bytes: int,
        *,
        _token: object = None,
    ) -> None:
        if _token is not _ISSUER_TOKEN:
            raise TypeError("AccessPolicy can only be created with AccessPolicy.from_roots().")
        self._roots: tuple[RootId, ...] = tuple(roots)
        self._root_fds = dict(root_fds)
        self._root_devs = dict(root_devs)
        self._max_bytes = max_bytes
        # الأطول أولًا — عشان الجذر المتداخل ياخد مساره.
        self._selection_order = tuple(sorted(self._roots, key=len, reverse=True))

    # ------------------------------------------------------------------
    # البناء
    # ------------------------------------------------------------------
    @classmethod
    def from_roots(cls, roots: Sequence[str], *, max_bytes: int) -> "AccessPolicy":
        """
        بيبني السياسة من جذور مسموحة صريحة.

        يرمي `ValueError` لو: القايمة فاضية، أو جذر مش نص مطلق، أو مش موجود،
        أو مش دليل، أو `max_bytes` خارج 1..64 MB. مفيش fallback مفتوح: سياسة
        بلا جذور مرفوضة.
        """
        if roots is None or isinstance(roots, (str, bytes)):
            raise ValueError("roots must be a sequence of absolute directory paths")
        root_list = list(roots)
        if not root_list:
            raise ValueError("at least one allowed root is required")

        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise ValueError("max_bytes must be an integer")
        if max_bytes < 1 or max_bytes > HARD_MAX_BYTES:
            raise ValueError(f"max_bytes must be between 1 and {HARD_MAX_BYTES}")

        resolved: List[RootId] = []
        fds: Dict[RootId, int] = {}
        devs: Dict[RootId, int] = {}
        try:
            for raw_root in root_list:
                if not isinstance(raw_root, str) or isinstance(raw_root, bytes):
                    raise ValueError("every allowed root must be a string path")
                if not raw_root:
                    raise ValueError("an allowed root cannot be empty")
                if "\x00" in raw_root:
                    raise ValueError("an allowed root cannot contain a NUL byte")
                if not os.path.isabs(raw_root):
                    raise ValueError(f"an allowed root must be absolute: {raw_root!r}")
                # realpath هنا للجذر فقط (عشان الجذر اللي هو symlink يتخزن
                # بمساره الحقيقي). ده مش ضمان أمني للمسارات المطلوبة.
                try:
                    real_root = os.path.realpath(raw_root, strict=True)
                except (OSError, ValueError, TypeError):
                    raise ValueError(f"allowed root does not exist: {raw_root!r}") from None
                if not os.path.isdir(real_root):
                    raise ValueError(f"allowed root is not a directory: {raw_root!r}")
                if real_root in fds:
                    continue
                fd = os.open(real_root, _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
                try:
                    st = os.fstat(fd)
                except OSError:
                    os.close(fd)
                    raise
                if not stat.S_ISDIR(st.st_mode):
                    os.close(fd)
                    raise ValueError(f"allowed root is not a directory: {raw_root!r}")
                fds[real_root] = fd
                devs[real_root] = st.st_dev
                resolved.append(real_root)
        except BaseException:
            for fd in fds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

        return cls(resolved, fds, devs, max_bytes, _token=_ISSUER_TOKEN)

    # ------------------------------------------------------------------
    # الواجهة العامة (خمس دوال)
    # ------------------------------------------------------------------
    def roots(self) -> tuple[RootId, ...]:
        """الجذور المسموحة بمساراتها الحقيقية، بترتيب الإدخال وبلا تكرار."""
        return self._roots

    def root_for(self, requested: str) -> RootId:
        """الجذر اللي بيتحل منه المسار (الأطول مطابقةً). يرمي AccessDenied."""
        path = self._normalize(requested)
        return self._select_root(path)

    def open_text(self, requested: str) -> AuthorizedFile:
        """
        بيفتح ملفًا نصيًا مفوّضًا. يرمي `AccessDenied` لكل رفض مسار،
        و`ResourceTooLarge` لو الملف أكبر من `max_bytes` (بحدود القراءة).
        """
        path = self._normalize(requested)
        root = self._select_root(path)
        parts = self._relative_parts(path, root)
        if not parts:
            raise AccessDenied("requested path is the root itself")

        parent_fds: List[int] = []
        final_fd = -1
        try:
            parent_fds = self._walk(root, parts[:-1])
            cur = parent_fds[-1] if parent_fds else self._root_fds[root]
            try:
                # O_NONBLOCK: FIFO/device مش بيعلّق الفتح. على ملف عادي مفيش أثر.
                final_fd = os.open(
                    parts[-1],
                    os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK,
                    dir_fd=cur,
                )
            except OSError as exc:
                raise AccessDenied(f"open failed: {_errno_name(exc)}") from None

            try:
                st = os.fstat(final_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise AccessDenied("not a regular file")
                if st.st_dev != self._root_devs[root]:
                    raise AccessDenied("device mismatch")
                # سياسة الـhard link: nlink لازم يكون 1، بلا استثناء.
                if st.st_nlink != 1:
                    raise AccessDenied("hard link rejected")
                if st.st_size > self._max_bytes:
                    raise ResourceTooLarge("size above limit")
                content = self._read_bounded(final_fd)
            except BaseException:
                os.close(final_fd)
                final_fd = -1
                raise

            authorized = AuthorizedFile(
                root=root,
                requested=requested,
                real_path=path,
                fd=final_fd,
                dev=st.st_dev,
                ino=st.st_ino,
                nlink=st.st_nlink,
                size=st.st_size,
                content=content,
                _token=_ISSUER_TOKEN,
            )
            final_fd = -1  # الملكية اتنقلت للكائن
            return authorized
        finally:
            for fd in parent_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if final_fd >= 0:
                try:
                    os.close(final_fd)
                except OSError:
                    pass

    def open_dir(self, requested: str) -> AuthorizedDir:
        """بيفتح دليلًا مفوّضًا (للـrepo). يرمي `AccessDenied` لأي رفض."""
        path = self._normalize(requested)
        root = self._select_root(path)
        parts = self._relative_parts(path, root)

        parent_fds: List[int] = []
        dir_fd = -1
        try:
            if not parts:
                dir_fd = os.dup(self._root_fds[root])
            else:
                parent_fds = self._walk(root, parts[:-1])
                cur = parent_fds[-1] if parent_fds else self._root_fds[root]
                try:
                    dir_fd = os.open(
                        parts[-1],
                        os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                        dir_fd=cur,
                    )
                except OSError as exc:
                    raise AccessDenied(f"open dir failed: {_errno_name(exc)}") from None

            try:
                st = os.fstat(dir_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise AccessDenied("not a directory")
                if st.st_dev != self._root_devs[root]:
                    raise AccessDenied("device mismatch")
            except BaseException:
                os.close(dir_fd)
                dir_fd = -1
                raise

            authorized = AuthorizedDir(
                root=root,
                requested=requested,
                real_path=path,
                fd=dir_fd,
                dev=st.st_dev,
                ino=st.st_ino,
                _token=_ISSUER_TOKEN,
            )
            dir_fd = -1
            return authorized
        finally:
            for fd in parent_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if dir_fd >= 0:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass

    # ------------------------------------------------------------------
    # context manager (اختياري): بيقفل fds الجذور عند الخروج
    # ------------------------------------------------------------------
    def __enter__(self) -> "AccessPolicy":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._close()

    # ------------------------------------------------------------------
    # داخلي
    # ------------------------------------------------------------------
    def _close(self) -> None:
        for fd in self._root_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        self._root_fds.clear()

    def _normalize(self, requested: str) -> str:
        """
        تطبيع وتحقق نصي. بيرفض: غير النص، الفاضي، NUL، الطويل، اللي بيبدأ
        بـ"-"، النسبي، وأي مكوّن `..` أو `.` أو فاضي. `.env` مسموح.
        """
        if isinstance(requested, bytes) or not isinstance(requested, str):
            raise AccessDenied("path is not a string")
        if not requested:
            raise AccessDenied("empty path")
        if "\x00" in requested:
            raise AccessDenied("NUL byte in path")
        if len(requested) > MAX_PATH_LENGTH:
            raise AccessDenied("path too long")
        if requested.startswith("-"):
            raise AccessDenied("path starts with a dash")
        if not os.path.isabs(requested):
            raise AccessDenied("relative path")

        body = requested[1:] if requested.startswith("/") else requested
        parts = body.split("/")
        for part in parts:
            if part in ("", ".", ".."):
                raise AccessDenied(f"invalid path component: {part!r}")
        return "/" + "/".join(parts)

    def _select_root(self, path: str) -> RootId:
        """أطول جذر بيطابق المسار على حدود مكوّن كامل."""
        for root in self._selection_order:
            if path == root:
                return root
            prefix = "/" if root == "/" else root + "/"
            if path.startswith(prefix):
                return root
        raise AccessDenied("outside allowed roots")

    def _relative_parts(self, path: str, root: RootId) -> List[str]:
        if path == root:
            return []
        rel = path[len(root):]
        if rel.startswith("/"):
            rel = rel[1:]
        return rel.split("/") if rel else []

    def _walk(self, root: RootId, components: Sequence[str]) -> List[int]:
        """بيفتح المكوّنات الوسطية بـ O_NOFOLLOW ويرجّع fds للقفل."""
        opened: List[int] = []
        cur = self._root_fds[root]
        try:
            for comp in components:
                try:
                    fd = os.open(comp, _O_NOFOLLOW | _O_PATH | _O_CLOEXEC, dir_fd=cur)
                except OSError as exc:
                    raise AccessDenied(f"component open failed: {_errno_name(exc)}") from None
                opened.append(fd)
                cur = fd
        except BaseException:
            for fd in opened:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        return opened

    def _read_bounded(self, fd: int) -> str:
        """
        قراءة من نفس الـfd بسقف فعلي: بنقرأ لحد max_bytes+1 بايت. لو تعدّينا
        السقف → ResourceTooLarge. الحجم بيتحدد بالقراءة، مش بـ st_size.
        """
        chunks: List[bytes] = []
        total = 0
        limit = self._max_bytes
        while True:
            want = min(_READ_CHUNK, limit + 1 - total)
            if want <= 0:
                raise ResourceTooLarge("size above limit")
            chunk = os.read(fd, want)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ResourceTooLarge("size above limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
