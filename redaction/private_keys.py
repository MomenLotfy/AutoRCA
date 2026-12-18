"""
redaction/private_keys.py
-----------------------------------------------------------------------------
تنقية المفاتيح الخاصة (PEM) بماسح حتمي fail-closed.

الفكرة الأساسية: علامة BEGIN معناها إن مفتاح بدأ، وعلامة END معناها إن مستوى
واحد قفل. المفتاح ما بيتقفلش غير لما العمق يرجع صفر. أي حالة مش مثبت فيها
الإقفال، بيتنقى كل اللي من أول BEGIN لآخر النص.

السياسة بالتفصيل:
1) عدّاد عمق: أول BEGIN بيرفع العمق لـ 1، وكل BEGIN متداخل بيرفعه، وكل END
   صالح بينزّله. الإقفال بيحصل لما العمق يرجع صفر.
2) لو النص خلص والعمق لسه أكبر من صفر → fail-closed من أول BEGIN لآخر النص.
3) لو END خارج نافذة البحث (MAX_END_SEARCH_CHARS) → نفس الحكاية: fail-closed
   لآخر النص، عشان النهاية مش مثبتة.
4) END من غير BEGIN متساوٍ، أو END زيادة بعد الإقفال → بيتجاهل ومش بيقفل
   أي مفتاح، ويفضل نص عادي.
5) العلامات بتتقري case-insensitive (BEGIN / begin / Begin) واسم الخوارزمية
   مش شرط يتطابق بين BEGIN وEND، ومفيش سقف 32 حرف على الاسم.
6) أي علامة BEGIN مش مثبت إنها كاملة (سطر أطول من MAX_MARKER_LINE بدون
   PRIVATE KEY-----) بتتعامل كمفتاح مفتوح، مش كنص آمن.

التكلفة: مسحة واحدة على النص (finditer على نمط ثابت الطول)، وكل علامة بتتفحص
مرة واحدة، والسطور بتتقري للأمام بس. مفيش regex بكميات غير محدودة ولا
backtracking، ومفيش أي منطقة بتتفحص مرتين. الإجمالي O(n) في الوقت وO(n) في
الذاكرة (النص الناتج)، مهما كان عدد العلامات أو شكلها.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Tuple

PRIVATE_KEY_TOKEN = "[REDACTED:PRIVATE_KEY]"

# نمط ثابت الطول: بيدوّر على بداية أي علامة (BEGIN أو END) بحروف كبيرة أو
# صغيرة. مفيش أي كمية غير محدودة هنا.
_MARKER_RE = re.compile(r"-----(BEGIN|END) ", re.IGNORECASE)

# فحص سريع قبل المسح: مفيش BEGIN يعني مفيش مفتاح بيبدأ، فالنص ما بيتغيّرش.
_BEGIN_START_RE = re.compile(r"-----BEGIN ", re.IGNORECASE)

# نهاية أي علامة PEM قياسية.
_MARKER_TAIL = "PRIVATE KEY-----"

# أقصى طول مقبول لسطر العلامة نفسه. لو السطر أطول من كده ومفيش فيه نهاية
# العلامة، بنتعامل معاه كمفتاح مفتوح (fail-closed) مش كنص آمن.
MAX_MARKER_LINE = 4096

# أقصى مسافة مسموحة بين BEGIN وEND المقابل له (من نهاية سطر BEGIN). اللي
# بعدها بنعتبر المفتاح غير مثبت الإقفال وننقّي لآخر النص.
MAX_END_SEARCH_CHARS = 262_144


def _marker_end(text: str, match: "re.Match[str]") -> Optional[int]:
    """
    بيرجّع موضع نهاية العلامة (آخر السطر) لو العلامة كاملة، أو None لو ده
    مجرد نص فيه كلمة BEGIN/END. السطر الطويل جدًا بدون نهاية العلامة بيتعامل
    كعلامة (fail-closed) عشان ما نعتبرهوش نص آمن.
    """
    line_end = text.find("\n", match.end())
    if line_end == -1:
        line_end = len(text)

    label = text[match.end():line_end].rstrip("\r \t")
    if label.upper().endswith(_MARKER_TAIL):
        return line_end

    if line_end - match.end() >= MAX_MARKER_LINE:
        return line_end

    return None


@dataclass(frozen=True)
class PrivateKeyScanner:
    """ماسح حتمي للمفاتيح الخاصة. name بيظهر في عدادات التقرير فقط."""

    name: str = "private_key"

    def apply(self, text: str) -> Tuple[str, int]:
        """يرجّع (النص المنقّى، عدد المفاتيح اللي اتنقّت)."""
        if not isinstance(text, str) or _BEGIN_START_RE.search(text) is None:
            # مفيش بداية علامة خالص: مفيش مفتاح ممكن يكون بدأ، فمفيش تنقية.
            return text, 0

        pieces = []
        cursor = 0          # آخر موضع اتنقل للناتج
        depth = 0           # عمق BEGIN/END
        key_start: Optional[int] = None
        key_limit = 0       # آخر موضع مسموح يقفل فيه المفتاح الحالي
        count = 0

        for match in _MARKER_RE.finditer(text):
            if match.start() < cursor:
                continue  # جوه منطقة اتنقّت خلاص

            marker_end = _marker_end(text, match)
            if marker_end is None:
                continue  # نص عادي فيه كلمة BEGIN/END، مش علامة

            is_begin = match.group(1).upper() == "BEGIN"

            if is_begin:
                if depth == 0:
                    key_start = match.start()
                    key_limit = marker_end + MAX_END_SEARCH_CHARS
                depth += 1
                continue

            # END
            if depth == 0:
                continue  # END لوحده أو زيادة بعد الإقفال: ما بيقفلش حاجة

            if depth == 1 and match.start() > key_limit:
                # الإقفال بره النافذة: النهاية مش مثبتة → fail-closed.
                break

            depth -= 1
            if depth == 0:
                pieces.append(text[cursor:key_start])
                pieces.append(PRIVATE_KEY_TOKEN)
                cursor = marker_end
                key_start = None
                count += 1

        if depth > 0:
            # مفيش إقفال مثبت لآخر النص → fail-closed من أول BEGIN.
            pieces.append(text[cursor:key_start])
            pieces.append(PRIVATE_KEY_TOKEN)
            cursor = len(text)
            count += 1

        pieces.append(text[cursor:])
        return "".join(pieces), count


DEFAULT_SCANNERS: Tuple[PrivateKeyScanner, ...] = (PrivateKeyScanner(),)
