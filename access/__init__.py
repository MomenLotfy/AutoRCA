"""
access — نقطة القراءة الوحيدة للملفات في AutoRCA (Sprint 5A).

الواجهة العامة: `AccessDenied`، `ResourceTooLarge`، `PlatformUnsupported`،
`RootId`، `AuthorizedFile`، `AuthorizedDir`، `AccessPolicy`.

`AccessPolicy` فيها خمس دوال بس: `from_roots`، `roots`، `root_for`،
`open_text`، `open_dir`. العلامة الداخلية لبناء الكائنات مابتتصدرش من هنا،
لكن ده حاجز ضد الاستخدام بالغلط مش حد أمني — راجع `access/types.py`.

5A مش مربوطة بأي نقطة دخول: الويب والـCLI والـcollectors ما بيستوردوش
الوحدة دي في المرحلة 5A.
"""

from __future__ import annotations

from .errors import AccessDenied, PlatformUnsupported, ResourceTooLarge
from .policy import AccessPolicy
from .types import AuthorizedDir, AuthorizedFile, RootId

__all__ = [
    "AccessDenied",
    "AccessPolicy",
    "AuthorizedDir",
    "AuthorizedFile",
    "PlatformUnsupported",
    "ResourceTooLarge",
    "RootId",
]
