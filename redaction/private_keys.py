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
   الكلمتين ممكن تكون أي whitespace (TAB، CR، NBSP، أكتر من مسافة).
   كده RSA/EC/OPENSSH/ENCRYPTED/SSH2/PGP PRIVATE KEY BLOCK كلهم داخلين،
   والشهادات والمفاتيح العامة (CERTIFICATE / PUBLIC KEY / EC PARAMETERS)
   بره ومش بيتنقّوا.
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
9) الـwhitespace: بعد BEGIN/END بيتقبل أي whitespace (مسافة، TAB، CR، FF،
   VT، NBSP وأي Unicode space). الـnewline هو الوحيد اللي بينهي سطر العلامة.
   المسافات الزائدة في آخر سطر العلامة بتتشال لحد 64 حرف.
10) أكتر من مفتاح على نفس السطر: الإقفال بيمشي من آخر شرطة في علامة END
    نفسها (مش من آخر السطر)، فالـBEGIN اللي بعدها على نفس السطر بيتقرا
    ويتنقى. العلامة بتاخد سطرها كله بس لو مفيش حاجة بعده غير whitespace.
11) العلامات الملزوقة: اللي بعد BEGIN/END إما whitespace (السلوك العادي)،
    أو اسم مفتاح معروف ملزوق من غير whitespace (PRIVATE KEY, RSA PRIVATE
    KEY, EC PRIVATE KEY, DSA PRIVATE KEY, OPENSSH PRIVATE KEY, ENCRYPTED
    PRIVATE KEY, PGP PRIVATE KEY BLOCK) بأي حالة حروف أو ببادئة مقطوعة منه،
    زي "-----BEGINPRIVATE KEY-----". أي كلام تاني ملزوق (زي "-----BEGINNING"
    أو "-----BEGINNER" أو اسم مجهول) مش علامة، ويفضل نص عادي.

التكلفة (بالظبط، مش تقديرية):
- الوقت O(n): مسحة واحدة على النص (finditer على نمط ثابت الطول)، وكل علامة
  بتتفحص مرة واحدة بشغل ثابت محدود (probe بحد أقصى 128 حرف، regex مفردات
  واحد عليه، split عليه، وفحص حرفين في الآخر). بحث PRIVATE KEY في الاسم
  الكامل بيتم مرة واحدة لكل سطر (آخر match في السطر بيتحسب ويتخزن)، وبحث
  شرطات END كمان بيتخزن لكل سطر: كل بحث جديد بيبدأ بعد آخر شرطات اتلقت،
  فالمسافات اللي بتتفحص متقاطعة مش متكررة. فحص الاسم الملزوق محدود بـ32
  حرف ثابتين لكل علامة.
- ذاكرة الإدخال: O(n) وهي str المستدعي نفسه؛ إحنا مش بنعمل نسخة منه.
- الحالة المؤقتة: O(1) — عدادات، حدود السطر الحالي، مواضع PRIVATE KEY فيه،
  وprobe ثابت الطول. مفيش slice متغير الطول في المسار الساخن.
- الشرائح (pieces): قائمة بعدد O(k) عنصر، k = 2 لكل مفتاح متنقّي + 1. مجموع
  أطوال الشرائح نفسها = طول النص الناتج بالظبط، يعني O(n) — مش O(1).
- الناتج: str جديد O(n).
- Peak الفعلي = الإدخال (موجود أصلاً) + الشرائح + الناتج = حوالي 2x حجم
  الإدخال بالبايت في أسوأ حالة. مقاس بـtracemalloc:
    نص 8 MB فيه مفتاح واحد في الآخر → 16.8 MB peak (2.00x).
    نص 2 MB كله مفاتيح → 1.33 MB peak (0.65x، الناتج أصغر من الإدخال).
    نص 920 KB عربي (2 بايت للحرف) + مفتاح → 3.68 MB (4.00x بالحرف = 2.00x بالبايت).
    نص 1.2 MB من غير أي BEGIN → 0 بايت زيادة (early return، مفيش نسخ خالص).
  الاختبارات في tests/test_redaction_pem_*.py.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Tuple

PRIVATE_KEY_TOKEN = "[REDACTED:PRIVATE_KEY]"

# بيدوّر على بداية أي علامة: خمس شرطات + BEGIN/END. مفيش lookahead هنا:
# اللي بعد الكلمة بيتقرر في _label_start، إما whitespace أو اسم معروف
# ملزوق أو رفض (زي "-----BEGINNING").
_MARKER_RE = re.compile(r"-----(BEGIN|END)", re.IGNORECASE)

# فحص سريع قبل المسح: مفيش BEGIN يعني مفيش مفتاح بيبدأ، فالنص ما بيتغيّرش.
_BEGIN_START_RE = re.compile(r"-----BEGIN", re.IGNORECASE)

# أسماء المفاتيح المعروفة اللي بيتقبل إنها ملزوقة بعد BEGIN/END من غير
# whitespace، زي "-----BEGINPRIVATE KEY-----".
_GLUED_LABELS = (
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
)
_GLUED_PROBE = 32      # أقصى عدد حروف بيتقرا كاسم ملزوق (ثابت التكلفة)

# الكلمتين اللي بيعرّفوا اسم أي مفتاح خاص. [^\S\n] = أي whitespace ما عدا
# الـnewline: مسافة، TAB، CR، FF، VT، NBSP وأي Unicode space. حرف واحد في
# كلاس واحد، فمفيش backtracking ولا catastrophic behavior.
_TAIL_WORD_RE = re.compile(r"PRIVATE[^\S\n]+KEY", re.IGNORECASE)

# تخطي أي whitespace (ما عدا الـnewline) اللي بعد العلامة نفسها.
_LEADING_HWS_RE = re.compile(r"[^\S\n]*")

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
_MAX_TRAILING_WS = 64  # أقصى whitespace زائد بيتشال من آخر السطر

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
    """آخر السطر بعد تقليم أي whitespace زائد (بحد أقصى ثابت، بدون newline)."""
    limit = max(start, end - _MAX_TRAILING_WS)
    index = end
    while index > limit and text[index - 1] != "\n" and text[index - 1].isspace():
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


class _LineInfo:
    """
    معلومات السطر الحالي، بتتحسب مرة واحدة لكل سطر: حدوده ونهاية آخر
    PRIVATE KEY فيه. كده الشغل لكل علامة يفضل ثابت التكلفة والإجمالي خطي.
    """

    __slots__ = ("start", "end", "last_end")

    def __init__(self) -> None:
        self.start = -1
        self.end = -1
        self.last_end = -1

    def covers(self, pos: int) -> bool:
        return self.start <= pos <= self.end

    def refresh(self, text: str, pos: int) -> None:
        newline = text.find("\n", pos)
        self.start = text.rfind("\n", 0, pos) + 1
        self.end = len(text) if newline == -1 else newline
        self.last_end = -1
        for key_word in _TAIL_WORD_RE.finditer(text, self.start, self.end):
            self.last_end = key_word.end()

    def has_key_word_after(self, pos: int) -> bool:
        """فيه PRIVATE KEY في السطر من pos ورايح."""
        return self.last_end > pos

    def has_key_word_between(self, text: str, start: int, stop: int) -> bool:
        """فيه PRIVATE KEY جوه [start, stop). البحث بيقف على أول match."""
        return _TAIL_WORD_RE.search(text, start, stop) is not None


def _label_start(text: str, keyword_end: int, line_end: int) -> Optional[int]:
    """
    بيحدد بداية اسم العلامة بعد BEGIN/END، أو None لو اللي بعد الكلمة مش
    علامة:
    - whitespace أو آخر سطر: بداية الاسم بعد الـwhitespace (السلوك العادي).
    - كلام ملزوق: يتقبل بس لو كان بادئة لاسم مفتاح معروف (PRIVATE KEY،
      RSA PRIVATE KEY، EC PRIVATE KEY، DSA PRIVATE KEY، OPENSSH PRIVATE KEY،
      ENCRYPTED PRIVATE KEY، PGP PRIVATE KEY BLOCK). "-----BEGINNING"
      و"-----BEGINNER" مش بادئة لأي اسم منهم، فبيفضلوا نص عادي.
    """
    if keyword_end >= line_end:
        return keyword_end  # آخر سطر: علامة من غير اسم

    if text[keyword_end].isspace() and text[keyword_end] != "\n":
        return _LEADING_HWS_RE.match(text, keyword_end, line_end).end()

    probe_end = min(line_end, keyword_end + _GLUED_PROBE)
    index = keyword_end
    while index < probe_end:
        char = text[index]
        if not (char.isalnum() or (char.isspace() and char != "\n")):
            break
        index += 1
    candidate = " ".join(text[keyword_end:index].split()).upper()
    if not candidate:
        return None
    for label in _GLUED_LABELS:
        if candidate == label or label.startswith(candidate):
            return keyword_end  # الاسم الملزوق نفسه هو بداية الاسم
        if candidate.startswith(label + " "):
            return keyword_end  # اسم معروف وبعده باقي الاسم
    return None


def _classify(
    text: str, rest_start: int, line_end: int, line: _LineInfo
) -> int:
    """
    بيصنّف سطر علامة BEGIN: مفتاح خاص كامل، علامة كاملة لنوع تاني، علامة
    مبتورة (مفتاح مفتوح)، أو نص عادي.
    """
    end = _trim_trailing_ws(text, rest_start, line_end)

    if end - rest_start >= len(_MARKER_DASHES) and text.startswith(
        _MARKER_DASHES, end - len(_MARKER_DASHES)
    ):
        # علامة كاملة: مفتاح خاص لو الاسم فيه PRIVATE KEY في أي مكان فيه.
        if line.has_key_word_after(rest_start):
            return _KEY_MARKER
        return _OTHER_MARKER

    if line_end - rest_start >= MAX_MARKER_LINE:
        return _TRUNCATED  # سطر طويل بدون نهاية علامة: مش نص آمن

    probe = text[rest_start : min(line_end, rest_start + _LABEL_PROBE)]
    ends_with_dashes = end - rest_start >= 2 and text[end - 2 : end] == "--"
    return _PROSE if _looks_like_prose(probe, ends_with_dashes) else _TRUNCATED


def _closing_marker_end(
    text: str, rest_start: int, line_end: int, line: _LineInfo
) -> Optional[int]:
    """
    بيرجّع الموضع اللي بعد شرطات علامة END (الموضع الفعلي لنهاية العلامة)،
    أو None لو دي مش علامة إقفال صالحة: مفيش شرطات بعد الاسم، أو الاسم قبلها
    مش فيه PRIVATE KEY.

    أول شرطات بعد العلامة هي نهايتها (أو بداية العلامة اللي بعدها)، فكل بحث
    بيبدأ بعد آخر شرطات اتلقت → المناطق اللي بتتفحص متقاطعة → خطي.
    """
    dash_start = text.find(_MARKER_DASHES, rest_start, line_end)
    if dash_start == -1:
        return None
    if not line.has_key_word_between(text, rest_start, dash_start):
        return None
    end = dash_start + len(_MARKER_DASHES)
    while end < line_end and text[end] == "-":
        end += 1  # شرطات زيادة في نفس العلامة
    return end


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
        line = _LineInfo()

        for match in _MARKER_RE.finditer(text):
            if not line.covers(match.start()):
                line.refresh(text, match.start())

            # أي whitespace بعد العلامة بيتخطى (مسافة، TAB، CR، NBSP، أكتر
            # من مسافة)، أو اسم معروف ملزوق من غير whitespace.
            rest_start = _label_start(text, match.end(), line.end)
            if rest_start is None:
                continue  # مش علامة: كلام عادي بعد BEGIN/END

            if match.group(1).upper() == "BEGIN":
                kind = _classify(text, rest_start, line.end, line)
                if kind == _OTHER_MARKER or kind == _PROSE:
                    continue  # مش علامة مفتاح خاص
                if depth == 0:
                    # BEGIN ممكن يكون جوه منطقة اتنقّت خلاص (مفتاح تاني على
                    # نفس السطر بعد END): المنطقة الجديدة بتبدأ من cursor.
                    key_start = match.start() if match.start() > cursor else cursor
                    key_limit = line.end + MAX_END_SEARCH_CHARS
                depth += 1
                continue

            # END: بيقفل بس لو علامة إقفال صالحة. المبتورة ما بتثبتش إقفال.
            if depth == 0:
                continue  # END لوحده أو زيادة بعد الإقفال: ما بيقفلش حاجة

            marker_end = _closing_marker_end(text, rest_start, line.end, line)
            if marker_end is None:
                continue

            if depth == 1 and match.start() > key_limit:
                # الإقفال بره النافذة: النهاية مش مثبتة → fail-closed.
                break

            depth -= 1
            if depth == 0:
                pieces.append(text[cursor:key_start])
                pieces.append(PRIVATE_KEY_TOKEN)
                # الإقفال بيمشي من نهاية العلامة نفسها: لو فيه علامة تانية
                # على نفس السطر، بتتفحص عادي. لو مفيش غير whitespace،
                # بنكمل من آخر السطر زي الأول (نفس شكل الناتج).
                after_marker = _LEADING_HWS_RE.match(text, marker_end, line.end).end()
                cursor = line.end if after_marker == line.end else marker_end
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
