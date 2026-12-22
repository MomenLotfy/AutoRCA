"""
access/types.py
-----------------------------------------------------------------------------
أنواع طبقة الوصول. الكائنين `AuthorizedFile` و`AuthorizedDir` هما الطريقة
الوحيدة لنقل ملف/دليل مفوّض لبقية الكود: فيهم `fd` مفتوح و`stat` مقروء من
نفس الـfd.

قيد البناء: `__init__` بياخد علامة داخلية (`_token`) مابتتصدرش من
`access/__init__.py`، فأي محاولة تبني الكائن برّه `AccessPolicy` بترمي
`TypeError`.

**حدود القيد ده:** ده حاجز ضد الاستخدام بالغلط، **مش حد أمني**. أي كود عنده
صلاحية الكتابة في المستودع يقدر يستورد `_ISSUER_TOKEN` من `access.types`
ويبني الكائن بنفسه. اللي بيمنع الالتفاف الحقيقي هو مراجعة الـdiff واختبار
الحدود البنيوي في `tests/test_access_boundary.py`.

مفيش دوال على الكائنات: الإغلاق بيحصل بـ `os.close(obj.fd)` في الـcollector
(أو `with AccessPolicy(...)` اللي بيقفل fds الجذور). الكائنات بيانات بس.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

# معرّف الجذر: المسار الحقيقي (realpath) للجذر المسموح، زي ما `roots()`
# بترجّعه بالحرف.
RootId = str

# العلامة الداخلية. موجودة في الموديول ده بس ومش بتتصدر من الحزمة.
_ISSUER_TOKEN: Final = object()

_ISSUER_ERROR = "AuthorizedFile/AuthorizedDir can only be created by AccessPolicy."


@dataclass(frozen=True, init=False)
class AuthorizedFile:
    """ملف مفوّض: fd مفتوح، stat مقروء من نفس الـfd، ومحتوى مقروء بسقف."""

    root: RootId
    requested: str
    real_path: str
    fd: int
    dev: int
    ino: int
    nlink: int
    size: int
    content: str

    def __init__(
        self,
        root: RootId,
        requested: str,
        real_path: str,
        fd: int,
        dev: int,
        ino: int,
        nlink: int,
        size: int,
        content: str,
        *,
        _token: object = None,
    ) -> None:
        if _token is not _ISSUER_TOKEN:
            raise TypeError(_ISSUER_ERROR)
        object.__setattr__(self, "root", root)
        object.__setattr__(self, "requested", requested)
        object.__setattr__(self, "real_path", real_path)
        object.__setattr__(self, "fd", fd)
        object.__setattr__(self, "dev", dev)
        object.__setattr__(self, "ino", ino)
        object.__setattr__(self, "nlink", nlink)
        object.__setattr__(self, "size", size)
        object.__setattr__(self, "content", content)


@dataclass(frozen=True, init=False)
class AuthorizedDir:
    """دليل مفوّض: fd مفتوح بـ O_DIRECTORY|O_NOFOLLOW وstat من نفس الـfd."""

    root: RootId
    requested: str
    real_path: str
    fd: int
    dev: int
    ino: int

    def __init__(
        self,
        root: RootId,
        requested: str,
        real_path: str,
        fd: int,
        dev: int,
        ino: int,
        *,
        _token: object = None,
    ) -> None:
        if _token is not _ISSUER_TOKEN:
            raise TypeError(_ISSUER_ERROR)
        object.__setattr__(self, "root", root)
        object.__setattr__(self, "requested", requested)
        object.__setattr__(self, "real_path", real_path)
        object.__setattr__(self, "fd", fd)
        object.__setattr__(self, "dev", dev)
        object.__setattr__(self, "ino", ino)
