"""
access/errors.py
-----------------------------------------------------------------------------
أخطاء طبقة الوصول. القاعدة الحاكمة: كل أسباب الرفض بترجع **نوع واحد
ورسالة واحدة**. السبب الداخلي (ENOENT / EACCES / ELOOP / خارج الجذور /
nlink / الحجم) بيتحفظ في `reason` للسجل الداخلي فقط، وعمره ما بيرجع
للعميل ولا بيظهر في أي رسالة.

`ResourceTooLarge` مستقل عن `AccessDenied` (مش subclass) عشان أي `except
AccessDenied` ما يبلعش حالة الحجم بالغلط، والحالة دي ليها معالجة مختلفة
(413 في الويب) زي ما المواصفات بتحدد.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

# الرسالة الموحدة الوحيدة لكل رفض مسار. نفس النص اللي بيرجع في الويب
# (400) وفي الـCLI. مفيش نسخة تانية منه في الكود.
DENY_MESSAGE = (
    "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."
)

# رسالة الحجم. مستقلة عن DENY_MESSAGE لأن الحالة مختلفة (413)، ومفيش فيها
# أي تفصيل عن المسار أو الاسم.
TOO_LARGE_MESSAGE = "The file is larger than the allowed limit."

# رسالة رفض ويندوز — بتظهر للمستخدم مرة واحدة عند البدء، بلا traceback.
PLATFORM_MESSAGE = (
    "AutoRCA requires Linux (macOS is best-effort). "
    "Windows is not supported in this version."
)


class AccessError(Exception):
    """الأصل المشترك لكل أخطاء طبقة الوصول (مش بيترمي بنفسه)."""


class AccessDenied(AccessError):
    """
    رفض مسار. النص الظاهر دايمًا `DENY_MESSAGE` بالحرف، وأي سبب داخلي
    بيتحفظ في `reason` للسجل فقط.
    """

    def __init__(self, reason: str = "") -> None:
        super().__init__(DENY_MESSAGE)
        # سبب داخلي للسجل. ممنوع طباعته للمستخدم أو إرساله في رد.
        self.reason = reason


class ResourceTooLarge(AccessError):
    """الملف أكبر من السقف المسموح — بيتحدد بالقراءة الفعلية مش بالـstat."""

    def __init__(self, reason: str = "") -> None:
        super().__init__(TOO_LARGE_MESSAGE)
        self.reason = reason


class PlatformUnsupported(RuntimeError):
    """النظام الحالي خارج النطاق (ويندوز) — رفض عند البدء."""

    def __init__(self, message: str = PLATFORM_MESSAGE) -> None:
        super().__init__(message)
