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
   مش شرط يتطابق بين BEGIN وEND، ومفيش سقف على طول الاسم.
6) العلامة الكاملة = سطر بينتهي بخمس شرطات، واسمها فيه كلمة PRIVATE KEY
   (بتتفحص في آخر 64 حرف قبل الشرطات). كده RSA/EC/OPENSSH/ENCRYPTED/SSH2/
   PGP PRIVATE KEY BLOCK كلهم داخلين، والشهادات والمفاتيح العامة
   (CERTIFICATE / PUBLIC KEY / EC PARAMETERS) بره ومش بيتنقّوا.
7) علامة BEGIN مبتورة (السطر مش بينتهي بخمس شرطات) مش بتتساب كنص آمن لو
   أول كلمة بعدها بادئة لكلمة من مفردات أسماء PEM المعروفة (PRIVATE, RSA, EC,
   DSA, ECDSA, ED25519, X25519, OPENSSH, ENCRYPTED, SSH2, PGP) بأي حالة حروف
   — أو لو مفيش أي كلمة بعدها — أو لو السطر أطول من MAX_MARKER_LINE. الحالات
   دي بتتعامل كمفتاح مفتوح (fail-closed)، وكذلك أول كلمة طويلة (8 حروف أو
   أكتر) كلها كابيتال = اسم خوارزمية طويل مبتور. القرار الصريح: علامة مبتورة
   أول كلمة بعدها مش من المفردات دي ومش كلمة كابيتال طويلة = نص عادي. وعلامة كاملة لنوع تاني
   (CERTIFICATE / PUBLIC KEY / EC PARAMETERS) قرارها صريح إنها مش مفتاح خاص.
8) علامة END مبتورة ما بتقفلش حاجة (النهاية مش مثبتة) → النتيجة fail-closed.
9) الـwhitespace: بعد BEGIN/END بيتقبل مسافة أو TAB أو أكتر من مسافة أو
   form feed / vertical tab، وكذلك المسافة بين PRIVATE وKEY جوه اسم العلامة.
   الـnewline هو الوحيد اللي بينهي سطر العلامة. المسافات الزائدة في آخر سطر
   العلامة بتتشال لحد 64 حرف.

التكلفة (بالظبط، مش تقديرية):
- الوقت: مسحة واحدة على النص (finditer على نمط ثابت الطول)، وكل علامة بتتفحص
  مرة واحدة بشغل ثابت محدود: تقليم مسافات لحد 8 حروف، فحص آخر 5 حروف، بحث
  literal-case-insensitive في آخر 64 حرف، وأول كلمة في أول 64 حرف بعد العلامة.
  حدود السطور بتتحسب مرة واحدة لكل سطر وبتتخزن (line_end)، فمفيش إعادة مسح
  لنفس السطر لكل علامة. الإجمالي O(n) مهما كان عدد العلامات في السطر الواحد.
- ذاكرة الإدخال: O(n) وهي str المستدعي نفسه؛ إحنا مش بنعمل نسخة منه.
- الحالة المؤقتة: O(1) — عدادات، حدود السطر الحالي، ومفيش أي slice متغير
  الطول في المسار الساخن (البحث بيتم على النص الأصلي بـpos/endpos).
- الشرائح (pieces): قائمة بعدد O(k) عنصر، k = 2 لكل مفتاح متنقّي + 1. مجموع
  أطوال الشرائح نفسها = طول النص الناتج بالظبط، يعني O(n) — مش O(1).
- الناتج: str جديد O(n).
- Peak الفعلي = الإدخال (موجود أصلاً) + الشرائح + الناتج = حوالي 2x حجم
  الإدخال بالبايت في أسوأ حالة. مقاس بـtracemalloc:
    نص 8 MB فيه مفتاح واحد في الآخر → 16.8 MB peak (2.00x).
    نص 2 MB كله مفاتيح → 1.33 MB peak (0.65x، الناتج أصغر من الإدخال).
    نص 920 KB عربي (2 بايت للحرف) + مفتاح → 3.68 MB (4.00x بالحرف = 2.00x بالبايت).
    نص 1.2 MB من غير أي BEGIN → 0 بايت زيادة (early return، مفيش نسخ خالص).
  الاختبارات في tests/test_redaction_pem_truncated.py.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Tuple

PRIVATE_KEY_TOKEN = "[REDACTED:PRIVATE_KEY]"

# الـhorizontal whitespace المسموح بعد BEGIN/END وجوه اسم العلامة: مسافة،
# TAB، form feed، vertical tab. الـnewline مش منهم لأنه بينهي سطر العلامة.
_HWS = " \t\f\v"

# بيدوّر على بداية أي علامة: خمس شرطات + BEGIN/END + (أي horizontal
# whitespace أو آخر سطر). نمط ثابت الطول، مفيش أي كمية غير محدودة فيه.
_MARKER_RE = re.compile(r"-----(BEGIN|END)(?=[ \t\f\v\r\n]|\Z)", re.IGNORECASE)

# فحص سريع قبل المسح: مفيش BEGIN يعني مفيش مفتاح بيبدأ، فالنص ما بيتغيّرش.
# لازم يقبل نفس الـwhitespace اللي _MARKER_RE بيقبله، وإلا كان بيعدي علامة.
_BEGIN_START_RE = re.compile(r"-----BEGIN(?=[ \t\f\v\r\n]|\Z)", re.IGNORECASE)

# اسم العلامة لازم يحتوي على الكلمتين دول. المسافة بينهم ممكن تكون TAB أو
# أكتر من مسافة، والبحث بيتم في نافذة ثابتة الطول على النص الأصلي نفسه
# (بدون slice) عشان التكلفة تفضل ثابتة لكل علامة.
_TAIL_WORD_RE = re.compile(r"PRIVATE[ \t\f\v]+KEY", re.IGNORECASE)

# أول كلمة في اسم العلامة (بحد أقصى 64 حرف من بعد العلامة).
_FIRST_WORD_RE = re.compile(r"[ \t\f\v]*([A-Za-z0-9]+)")

# تخطي كل الـhorizontal whitespace اللي بعد العلامة نفسها.
_LEADING_HWS_RE = re.compile(r"[ \t\f\v]*")

# العلامة الكاملة بتنتهي بخمس شرطات.
_MARKER_DASHES = "-----"
_TAIL_WORD = "PRIVATE KEY"
_TAIL_WINDOW = 64      # آخر 64 حرف قبل الشرطات اللي بيتفحصوا للاسم
_LABEL_PROBE = 64      # أول 64 حرف بعد العلامة اللي بيتفحصوا للعلامة المبتورة
_MAX_TRAILING_WS = 64  # أقصى مسافات/Tabs زائدة بتتشال من آخر السطر

# أقصى طول مقبول لسطر العلامة نفسه. لو السطر أطول من كده ومفيش فيه نهاية
# العلامة، بنتعامل معاه كمفتاح مفتوح (fail-closed) مش كنص آمن.
MAX_MARKER_LINE = 4096

# أقصى مسافة مسموحة بين BEGIN وEND المقابل له (من نهاية سطر BEGIN). اللي
# بعدها بنعتبر المفتاح غير مثبت الإقفال وننقّي لآخر النص.
MAX_END_SEARCH_CHARS = 262_144

# أول كلمة في اسم علامة PEM معروفة. علامة مبتورة أول كلمة بعدها بادئة لواحدة
# من دول بتتعامل كمفتاح مفتوح، وأي كلمة تانية = نص عادي.
_PEM_LABEL_WORDS = frozenset(
    {
        "PRIVATE",
        "RSA",
        "EC",
        "DSA",
        "ECDSA",
        "ED25519",
        "X25519",
        "OPENSSH",
        "ENCRYPTED",
        "SSH2",
        "PGP",
    }
)

# نتيجة تصنيف سطر العلامة.
_KEY_MARKER = 1      # علامة كاملة لمفتاح خاص
_OTHER_MARKER = 2    # علامة كاملة لنوع تاني (شهادة / مفتاح عام / parameters)
_TRUNCATED = 3       # علامة مبتورة محتملة
_PROSE = 4           # نص عادي فيه كلمة BEGIN/END


def _trim_trailing_ws(text: str, start: int, end: int) -> int:
    """آخر السطر بعد تقليم المسافات والـTabs الزائدة (بحد أقصى ثابت)."""
    limit = max(start, end - _MAX_TRAILING_WS)
    index = end
    while index > limit and text[index - 1] in _HWS + "\r":
        index -= 1
    return index


def _classify(text: str, rest_start: int, line_end: int) -> int:
    """
    بيصنّف السطر اللي فيه العلامة: مفتاح خاص كامل، علامة كاملة لنوع تاني،
    علامة مبتورة محتملة، أو نص عادي. الشغل هنا ثابت التكلفة: مفيش slice
    بطول السطر ولا بحث بكميات غير محدودة.
    """
    end = _trim_trailing_ws(text, rest_start, line_end)

    if end - rest_start >= len(_MARKER_DASHES) and text.startswith(
        _MARKER_DASHES, end - len(_MARKER_DASHES)
    ):
        # علامة كاملة: مفتاح خاص بس لو اسمها فيه PRIVATE KEY.
        tail_start = end - len(_MARKER_DASHES)
        word_start = tail_start - len(_TAIL_WORD)
        if word_start >= rest_start and text[word_start:tail_start].upper() == _TAIL_WORD:
            return _KEY_MARKER
        window_start = max(rest_start, tail_start - _TAIL_WINDOW)
        if _TAIL_WORD_RE.search(text, window_start, tail_start):
            return _KEY_MARKER
        return _OTHER_MARKER

    if line_end - rest_start >= MAX_MARKER_LINE:
        return _TRUNCATED  # سطر طويل بدون نهاية علامة: مش نص آمن

    first_word = _FIRST_WORD_RE.match(
        text, rest_start, min(line_end, rest_start + _LABEL_PROBE)
    )
    if first_word is None:
        return _TRUNCATED  # "-----BEGIN" وبعدها مفيش أي كلمة: علامة ناقصة

    raw_first = first_word.group(1)
    first = raw_first.upper()
    if len(first) < 2:
        return _PROSE
    for label in _PEM_LABEL_WORDS:
        if label.startswith(first):
            return _TRUNCATED
    if len(raw_first) >= 8 and raw_first.isalpha() and raw_first.isupper():
        # كلمة أولى طويلة كلها كابيتال: اسم خوارزمية طويل مبتور، مش كلمة إنجليزي.
        return _TRUNCATED
    return _PROSE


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

        # حدود السطر الحالي: بتتحسب مرة واحدة لكل سطر وبتتخزن، عشان آلاف
        # العلامات في سطر واحد ما تعملش إعادة مسح لنفس السطر لكل علامة.
        line_start = -1
        line_end = -1

        for match in _MARKER_RE.finditer(text):
            if match.start() < cursor:
                continue  # جوه منطقة اتنقّت خلاص

            if not line_start <= match.start() <= line_end:
                newline = text.find("\n", match.start())
                line_start = match.start()
                line_end = len(text) if newline == -1 else newline

            # كل الـhorizontal whitespace بعد العلامة بيتخطى (مسافة، TAB،
            # أكتر من مسافة)، وإلا كان اسم العلامة بيتقرا غلط.
            rest_start = _LEADING_HWS_RE.match(text, match.end(), line_end).end()

            kind = _classify(text, rest_start, line_end)
            is_begin = match.group(1).upper() == "BEGIN"

            if is_begin:
                if kind == _OTHER_MARKER or kind == _PROSE:
                    continue  # مش علامة مفتاح خاص
                if depth == 0:
                    key_start = match.start()
                    key_limit = line_end + MAX_END_SEARCH_CHARS
                depth += 1
                continue

            # END: بيقفل بس لو علامة كاملة. المبتورة ما بتثبتش إقفال.
            if kind != _KEY_MARKER or depth == 0:
                continue  # END لوحده أو زيادة بعد الإقفال: ما بيقفلش حاجة

            if depth == 1 and match.start() > key_limit:
                # الإقفال بره النافذة: النهاية مش مثبتة → fail-closed.
                break

            depth -= 1
            if depth == 0:
                pieces.append(text[cursor:key_start])
                pieces.append(PRIVATE_KEY_TOKEN)
                cursor = line_end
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
