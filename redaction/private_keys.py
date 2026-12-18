"""
redaction/private_keys.py
-----------------------------------------------------------------------------
تنقية المفاتيح الخاصة (PEM) بماسح حتمي بدل تعبير نمطي واحد.

المشكلة اللي الماسح ده بيحلها: أي نمط نمطي لمفتاح خاص لازم يكون له سقف على
عدد الحروف (منعًا لأي ReDoS)، والسقف ده معناه إن مفتاح أطول من السقف كان
بيتنقى جزء منه بس والباقي يفضل ظاهر. هنا مفيش سقف على جسم المفتاح:

- البداية بتتلقى بنمط محدود الطول (سطر -----BEGIN ... PRIVATE KEY-----).
- النهاية بتتلقى بـ str.find (بحث خطي، مفيش regex ولا backtracking).
- لو فيه END: بيتنقى من BEGIN لحد ما بعد END، مهما كان الطول.
- لو مفيش END: fail-closed — بيتنقى جسم المفتاح كله (كل السطور اللي شكلها
  base64) وبيتوقف عند أول سطر مش base64، فباقي اللوج بيفضل موجود.
- لو جسم المفتاح كمّل لآخر النص: بيتنقى لآخر النص.
- لو جسم المفتاح تعدى MAX_BLOCK_CHARS بدون END: بيتنقى لآخر النص (fail-closed).

التكلفة خطية: كل حرف بيتقرأ عدد ثابت من المرات، ومفيش أي رجوع للخلف.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Tuple

PRIVATE_KEY_TOKEN = "[REDACTED:PRIVATE_KEY]"

# سقف طول علامة البداية/النهاية نفسها (اسم الخوارزمية) — مش جسم المفتاح.
_MAX_MARKER_NAME = 32

# أقصى مسافة بحث عن END بعد BEGIN (حماية من تكرار البحث على نص ضخم).
MAX_END_SEARCH_CHARS = 262_144

# أقصى حجم لجسم مفتاح واحد قبل ما نعتبره غير مغلق وننقّي لآخر النص.
MAX_BLOCK_CHARS = 8_000_000

_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,%d}PRIVATE KEY-----" % _MAX_MARKER_NAME
)
_END_RE = re.compile(
    r"-----END [A-Z0-9 ]{0,%d}PRIVATE KEY-----" % _MAX_MARKER_NAME
)
# سطر جسم PEM: base64 قياسي فقط، بدون أي كمية غير محدودة على مجموعات متداخلة.
_BODY_LINE_RE = re.compile(r"[A-Za-z0-9+/=]+")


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

            pieces.append(text[cursor:begin.start()])
            block_start = begin.start()

            # 1) مفتاح مغلق: END داخل نافذة البحث.
            search_limit = min(len(text), begin.end() + MAX_END_SEARCH_CHARS)
            end = _END_RE.search(text, begin.end(), search_limit)
            if end is not None:
                pieces.append(PRIVATE_KEY_TOKEN)
                cursor = end.end()
                count += 1
                continue

            # 2) مفتاح غير مغلق: ننقّي جسمه (سطور base64) لحد أول سطر مش base64.
            cursor = self._consume_unterminated_body(text, begin.end(), pieces)
            count += 1
            if cursor >= len(text):
                break
            if cursor <= block_start:  # pragma: no cover - حماية من حلقة لا نهائية
                cursor = block_start + 1

        return "".join(pieces), count

    @staticmethod
    def _consume_unterminated_body(text: str, body_start: int, pieces: list) -> int:
        """يستبدل جسم مفتاح بلا END، ويرجّع الموضع اللي نكمل منه."""
        # نخطّي باقي سطر BEGIN.
        newline = text.find("\n", body_start)
        if newline == -1:
            pieces.append(PRIVATE_KEY_TOKEN)
            return len(text)

        cursor = newline + 1
        consumed_start = cursor

        while cursor < len(text):
            line_end = text.find("\n", cursor)
            stop = len(text) if line_end == -1 else line_end
            line = text[cursor:stop].strip()

            if not line or not _BODY_LINE_RE.fullmatch(line):
                break  # أول سطر مش جزء من جسم المفتاح: يفضل زي ما هو.

            cursor = len(text) if line_end == -1 else line_end + 1

            if cursor - consumed_start > MAX_BLOCK_CHARS:
                # جسم ضخم بلا نهاية: fail-closed لآخر النص.
                pieces.append(PRIVATE_KEY_TOKEN)
                return len(text)

        pieces.append(PRIVATE_KEY_TOKEN)
        return cursor


DEFAULT_SCANNERS: Tuple[PrivateKeyScanner, ...] = (PrivateKeyScanner(),)
