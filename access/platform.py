"""
access/platform.py
-----------------------------------------------------------------------------
سياسة النظام: لينكس دعم كامل، ماك best-effort، ويندوز رفض صريح.

الرفض بيحصل عند **الاستدعاء** (`ensure_supported_platform`) مش عند
الاستيراد: استيراد `access` على ويندوز ما بيرميش، عشان نقاط الدخول تقدر
تطبع `--help` و`--version` قبل ما تقرر ترفض. نقطة الدخول بتنادي الدالة دي
قبل أي قراءة إعداد أو فتح ملف.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import sys

from .errors import PLATFORM_MESSAGE, PlatformUnsupported

# لينكس: دعم كامل. ماك: best-effort بقيود موثقة. أي حاجة تانية: مرفوضة.
FULL_SUPPORT = ("linux",)
BEST_EFFORT = ("darwin",)

BEST_EFFORT_NOTICE = (
    "macOS is best-effort: no mount namespace, and the working-directory pin "
    "for git (/dev/fd) is unconfirmed. See docs/SECURITY_FILE_ACCESS.md."
)


def current_platform(platform: str | None = None) -> str:
    """النظام الحالي: القيمة المعطاة (للاختبار) أو `sys.platform`."""
    return sys.platform if platform is None else platform


def is_windows(platform: str | None = None) -> bool:
    return current_platform(platform).startswith("win")


def is_best_effort(platform: str | None = None) -> bool:
    return current_platform(platform) in BEST_EFFORT


def ensure_supported_platform(platform: str | None = None) -> str:
    """
    بترمي `PlatformUnsupported` على ويندوز، وبترجّع اسم النظام غير كده.

    بتتنادى من `cli.main()` و`web_app.main()` قبل أي عمل، وبترمي رسالة
    واحدة بلا traceback وبلا مسارات.
    """
    plat = current_platform(platform)
    if plat.startswith("win"):
        raise PlatformUnsupported(PLATFORM_MESSAGE)
    return plat
