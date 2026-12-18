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
   مش شرط يتطابق بين BEGIN وEND.
6) العلامة الكاملة = سطر بينتهي بخمس شرطات. بتعتبر مفتاح خاص لو الاسم كله
   فيه PRIVATE KEY في أي مكان (بأي طول، مش آخر 64 حرف بس)، والمسافة بين
   الكلمتين ممكن تكون TAB أو أكتر من مسافة. كده RSA/EC/OPENSSH/ENCRYPTED/
   SSH2/PGP PRIVATE KEY BLOCK كلهم داخلين، والشهادات والمفاتيح العامة
   (CERTIFICATE / PUBLIC KEY / EC PARAMETERS) بره ومش بيتنقّوا.
7) علامة BEGIN المبتورة (السطر مش بينتهي بخمس شرطات) بتتعامل كمفتاح مفتوح
   (fail-closed) إلا لو السطر نص عادي، وده التعريف الوحيد للنص العادي:
   السطر بعده كلام فيه 3 كلمات أو أكتر، ومفيهوش أي كلمة من مفردات المفاتيح
   (KEY, PRIVATE, SECRET, MATERIAL, PEM, PKCS, OPENSSH, RSA, ECDSA, DSA, EC,
   ED25519, X25519, PGP, SSH, ENCRYPTED)، ومش منتهي بشرطتين أو أكتر (يعني
   شرطات الإقفال مش مقطوعة)، ومش كله حروف كابيتال. أي حالة تانية = مفتاح
   مفتوح. يعني الـlabel المجهول، الـlowercase، اللي فيه TAB، اللي من غير اسم،
   واللي اسمه طويل — كلهم بيتنقّوا مش بيتسابوا كنص آمن.
   الثمن المعلن الوحيد: لو السطر اتقري كنص عادي (زي
   "-----BEGIN is how the header starts")، فالعلامة مش علامة واللي بعديها
   مش بيتنقّى. ده مطلوب صراحة (ما ننقّيش نص عادي)، ومحدود: أي كلمة مفاتيح،
   أو شرطتين في الآخر، أو كلمة كابيتال، أو أقل من 3 كلمات بترجّع السلوك
   fail-closed.
8) علامة END مبتورة ما بتقفلش حاجة (النهاية مش مثبتة) → النتيجة fail-closed.
9) الـwhitespace: بعد BEGIN/END بيتقبل مسافة أو TAB أو أكتر من مسافة أو
   form feed / vertical tab، وكذلك المسافة بين PRIVATE وKEY جوه اسم العلامة.
   الـnewline هو الوحيد اللي بينهي سطر العلامة. المسافات الزائدة في آخر سطر
   العلامة بتتشال لحد 64 حرف.

التكلفة (بالظبط، مش تقديرية):
- الوقت O(n): مسحة واحدة على النص (finditer على نمط ثابت الطول)، وكل علامة
  بتتفحص مرة واحدة بشغل ثابت محدود (probe بحد أقصى 128 حرف، regex مفردات
  واحد عليه، split عليه، وفحص حرفين في الآخر). بحث PRIVATE KEY في الاسم
  الكامل بيتم مرة واحدة لكل سطر (آخر match في السطر بيتحسب ويتخزن)، وكل
  العلامات اللي على نفس السطر بيستخدموا نفس النتيجة — فآلاف العلامات في
  سطر واحد ما بيعملوش بحث متكرر ولا O(n²).
- ذاكرة الإدخال: O(n) وهي str المستدعي نفسه؛ إحنا مش بنعمل نسخة منه.
- الحالة المؤقتة: O(1) — عدادات، حدود السطر الحالي، آخر موضع لـPRIVATE KEY
  في السطر، وprobe ثابت الطول. مفيش slice متغير الطول في المسار الساخن.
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

# الكلمتين اللي بيعرّفوا اسم أي مفتاح خاص. المسافة بينهم ممكن تكون TAB أو
# أكتر من مسافة. البحث بيتم على النص الأصلي بـpos/endpos (بدون slice).
_TAIL_WORD_RE = re.compile(r"PRIVATE[ \t\f\v]+KEY", re.IGNORECASE)

# تخطي كل الـhorizontal whitespace اللي بعد العلامة نفسها.
_LEADING_HWS_RE = re.compile(r"[ \t\f\v]*")

# مفردات أسماء المفاتيح. وجود أي كلمة منها في أول 128 حرف بعد العلامة
# بيمنع اعتبار السطر نص عادي (بيتعامل كمفتاح مفتوح).
_LABEL_VOCAB_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:KEY|PRIVATE|SECRET|MATERIAL|PEM|PKCS\d*|OPENSSH|RSA|ECDSA|DSA|EC"
    r"|ED25519|X25519|PGP|SSH\d*|ENCRYPTED)"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# العلامة الكاملة بتنتهي بخمس شرطات.
_MARKER_DASHES = "-----"
_TAIL_WORD = "PRIVATE KEY"
_LABEL_PROBE = 128     # أقصى عدد حروف بيتفحصوا بعد العلامة المبتورة
_PROSE_MIN_WORDS = 3   # أقل عدد كلمات يخلي السطر ممكن يكون نص عادي
_MAX_TRAILING_WS = 64  # أقصى مسافات/Tabs زائدة بتتشال من آخر السطر

# أقصى طول مقبول لسطر العلامة نفسه. لو السطر أطول من كده ومفيش فيه نهاية
# العلامة، بنتعامل معاه كمفتاح مفتوح (fail-closed) مش كنص آمن.
MAX_MARKER_LINE = 4096

# أقصى مسافة مسموحة بين BEGIN وEND المقابل له (من نهاية سطر BEGIN). اللي
# بعدها بنعتبر المفتاح غير مثبت الإقفال وننقّي لآخر النص.
MAX_END_SEARCH_CHARS = 262_144

# نتيجة تصنيف سطر العلامة.
_KEY_MARKER = 1      # علامة كاملة لمفتاح خاص
_OTHER_MARKER = 2    # علامة كاملة لنوع تاني (شهادة / مفتاح عام / parameters)
_TRUNCATED = 3       # علامة مبتورة: مفتاح مفتوح
_PROSE = 4           # نص عادي فيه كلمة BEGIN/END


def _trim_trailing_ws(text: str, start: int, end: int) -> int:
    """آخر السطر بعد تقليم المسافات والـTabs الزائدة (بحد أقصى ثابت)."""
    limit = max(start, end - _MAX_TRAILING_WS)
    index = end
    while index > limit and text[index - 1] in _HWS + "\r":
        index -= 1
    return index


def _looks_like_prose(probe: str, ends_with_dashes: bool) -> bool:
    """
    True لو اللي بعد العلامة شكله كلام عادي: 3 كلمات أو أكتر، مفيش ولا كلمة
    من مفردات المفاتيح، شرطات الإقفال مش مقطوعة في آخر السطر، ومش كله حروف
    كابيتال. ده هو التعريف الوحيد اللي بيسمح بترك علامة مبتورة كنص عادي.
    """
    words = probe.split()
    if not words:
        return False  # مفيش أي كلمة: علامة ناقصة
    if ends_with_dashes:
        return False  # شرطات الإقفال مقطوعة
    if _LABEL_VOCAB_RE.search(probe):
        return False  # فيه كلمة من مفردات المفاتيح
    alpha_words = [word for word in words if any(char.isalpha() for char in word)]
    if alpha_words and all(word.isupper() for word in alpha_words):
        return False  # اسم PEM عادة كله كابيتال
    return len(words) >= _PROSE_MIN_WORDS


def _classify(
    text: str, rest_start: int, line_end: int, line_key_word_end: int
) -> int:
    """
    بيصنّف السطر اللي فيه العلامة: مفتاح خاص كامل، علامة كاملة لنوع تاني،
    علامة مبتورة (مفتاح مفتوح)، أو نص عادي.

    line_key_word_end = نهاية آخر PRIVATE KEY في السطر كله (أو -1)، محسوبة
    مرة واحدة لكل سطر في apply — عشان البحث في الاسم الكامل يفضل خطي.
    """
    end = _trim_trailing_ws(text, rest_start, line_end)

    if end - rest_start >= len(_MARKER_DASHES) and text.startswith(
        _MARKER_DASHES, end - len(_MARKER_DASHES)
    ):
        # علامة كاملة: مفتاح خاص لو الاسم فيه PRIVATE KEY في أي مكان فيه.
        if line_key_word_end > rest_start:
            return _KEY_MARKER
        return _OTHER_MARKER

    if line_end - rest_start >= MAX_MARKER_LINE:
        return _TRUNCATED  # سطر طويل بدون نهاية علامة: مش نص آمن

    probe = text[rest_start : min(line_end, rest_start + _LABEL_PROBE)]
    ends_with_dashes = end - rest_start >= 2 and text[end - 2 : end] == "--"
    return _PROSE if _looks_like_prose(probe, ends_with_dashes) else _TRUNCATED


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

        # حدود السطر الحالي + نهاية آخر PRIVATE KEY فيه: بيتحسبوا مرة واحدة
        # لكل سطر، عشان آلاف العلامات في سطر واحد ما تعملش بحث متكرر.
        line_start = -1
        line_end = -1
        line_key_word_end = -1

        for match in _MARKER_RE.finditer(text):
            if match.start() < cursor:
                continue  # جوه منطقة اتنقّت خلاص

            if not line_start <= match.start() <= line_end:
                newline = text.find("\n", match.start())
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_end = len(text) if newline == -1 else newline
                line_key_word_end = -1
                for key_word in _TAIL_WORD_RE.finditer(text, line_start, line_end):
                    line_key_word_end = key_word.end()

            # كل الـhorizontal whitespace بعد العلامة بيتخطى (مسافة، TAB،
            # أكتر من مسافة)، وإلا كان اسم العلامة بيتقرا غلط.
            rest_start = _LEADING_HWS_RE.match(text, match.end(), line_end).end()

            kind = _classify(text, rest_start, line_end, line_key_word_end)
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
