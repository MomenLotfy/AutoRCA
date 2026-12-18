"""
redaction/private_keys.py
-----------------------------------------------------------------------------
تنقية المفاتيح الخاصة (PEM) بماسح حتمي fail-closed بدل تعبير نمطي.

القاعدة الوحيدة: علامة BEGIN معناها إن فيه مفتاح بيبدأ هنا، ومش بنفترض أبدًا
إن المفتاح خلص قبل ما نشوف علامة END. لو النهاية مش مثبتة، بيتنقى كل اللي من
BEGIN لآخر النص — ده أغلى من إن جسم المفتاح يفضل ظاهر، والفرق إن النص اللي
بيتمسح مش سر، واللي بيفضل لو منقّصناه سر.

السياسة بالترتيب:
1) BEGIN موجود وEND موجود جوه نافذة البحث → بيتنقى من BEGIN لحد آخر END.
2) BEGIN موجود ومفيش END جوه النافذة → بيتنقى من BEGIN لآخر النص، والمسح
   بيتوقف (مفيش حاجة بعده تتفحص، فمفيش أي جزء من جسم المفتاح يفضل ظاهر).
3) مفيش BEGIN صالح → النص ما بيتغيّرش بالحرف.

ليه مفيش فحص لسطور base64: في النسخة السابقة كان الماسح بيوقف عند أول سطر
مش base64 ويفترض إن المفتاح خلص، وده كان بيسيب جسم المفتاح اللي بعده ظاهر.
مفيش طريقة نثبت بيها إن المفتاح خلص غير علامة END، فالسطور مش دليل.

التكلفة: البحث عن END بيبدأ من بعد BEGIN وبيقف عند أول END؛ المناطق اللي
بتتفحص مش متداخلة (كل بحث بيبدأ بعد آخر END اتلقى)، والبحث الفاشل الوحيد هو
الأخير لأنه بينهي المسح. يعني الإجمالي خطي في حجم النص + نافذة واحدة كحد
أقصى، مهما كان عدد علامات BEGIN. مفيش regex بكميات غير محدودة ولا backtracking.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Tuple

PRIVATE_KEY_TOKEN = "[REDACTED:PRIVATE_KEY]"

# سقف طول اسم الخوارزمية في العلامة نفسها (مش جسم المفتاح).
_MAX_MARKER_NAME = 32

# أقصى مسافة بحث عن END بعد BEGIN. اللي بعده بنعتبر المفتاح غير مغلق
# وننقّي لآخر النص — السقف ده لتكلفة البحث، ومش مسموح إنه يسبب تسريب جزئي.
MAX_END_SEARCH_CHARS = 262_144

_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,%d}PRIVATE KEY-----" % _MAX_MARKER_NAME
)
_END_RE = re.compile(
    r"-----END [A-Z0-9 ]{0,%d}PRIVATE KEY-----" % _MAX_MARKER_NAME
)


@dataclass(frozen=True)
class PrivateKeyScanner:
    """ماسح حتمي للمفاتيح الخاصة. name بيظهر في عدادات التقرير فقط."""

    name: str = "private_key"

    def apply(self, text: str) -> Tuple[str, int]:
        """يرجّع (النص المنقّى، عدد المفاتيح اللي اتنقّت)."""
        if not isinstance(text, str) or "PRIVATE KEY-----" not in text:
            return text, 0

        pieces = []
        cursor = 0
        count = 0

        while True:
            begin = _BEGIN_RE.search(text, cursor)
            if begin is None:
                pieces.append(text[cursor:])
                break

            # النص اللي قبل المفتاح بيفضل زي ما هو.
            pieces.append(text[cursor:begin.start()])

            search_limit = min(len(text), begin.end() + MAX_END_SEARCH_CHARS)
            end = _END_RE.search(text, begin.end(), search_limit)

            pieces.append(PRIVATE_KEY_TOKEN)
            count += 1

            if end is None:
                # fail-closed: النهاية مش مثبتة → ننقّي لآخر النص ونتوقف.
                cursor = len(text)
                break

            cursor = end.end()

        return "".join(pieces), count


DEFAULT_SCANNERS: Tuple[PrivateKeyScanner, ...] = (PrivateKeyScanner(),)
