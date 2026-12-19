"""
tests/test_redaction_pem_truncated.py
-----------------------------------------------------------------------------
اختبارات المراجعة الأخيرة على الماسح:

1) العلامات المبتورة: "-----BEGIN PRIVATE KEY---" وأمثالها لازم تتعامل
   كمفتاح مفتوح (fail-closed)، والنصوص العادية المشابهة ما بتتنقّاش.
2) نفس السطر: آلاف العلامات في سطر واحد من غير newline — التكلفة خطية،
   مش O(n²) زي ما كانت (كل علامة كانت بتعيد البحث عن آخر السطر).
3) الذاكرة: الشرائح والناتج O(n)، والحالة المؤقتة O(1) — مقاسة بـtracemalloc.

كل جسم مفتاح مولَّد في الاختبار بسطور مميزة، والتحقق على ظهور أي سطر من أي
جسم في المخرجات — مش على وجود أو غياب العلامات.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import time
import tracemalloc

import pytest

from redaction import Redactor, redact_text
from redaction.private_keys import (
    MAX_MARKER_LINE,
    PRIVATE_KEY_TOKEN,
    PrivateKeyScanner,
)

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _line(tag: str, width: int = 64) -> str:
    seed = f"{tag}".encode().hex().upper()[:6]
    body = "".join(_ALPHABET[(index + len(seed)) % len(_ALPHABET)] for index in range(width - len(seed)))
    return f"{seed}{body}"[:width]


def _body(prefix: str, lines: int = 6) -> str:
    return "\n".join(_line(f"{prefix}{index:03d}") for index in range(lines))


def _assert_no_leak(bodies, output: str) -> None:
    for name, body in bodies.items():
        for line in body.splitlines():
            assert line not in output, f"سطر من جسم {name} ظاهر: {line[:10]}…"


# =============================================================================
# 1) علامة BEGIN مبتورة + جسم مفتاح
# =============================================================================

TRUNCATED_MARKERS = (
    "-----BEGIN PRIVATE KEY---",     # شرطة ناقصة من النهاية (المثال المطلوب)
    "-----BEGIN PRIVATE KEY----",    # شرطتين ناقصين
    "-----BEGIN PRIV",               # الكلمة نفسها مبتورة
    "-----BEGIN PR",                 # أول حرفين بس
    "-----BEGIN RSA PRIV",
    "-----BEGIN OPENSSH PRIVATE",
    "-----BEGIN PGP PRIVATE",
    "-----BEGIN",                    # من غير مسافة ولا اسم
    "-----BEGIN ",                   # مسافة بس
    "-----begin private key---",     # حروف صغيرة
    "-----BeGiN Private Key---",     # حروف مختلطة
    "-----BEGIN PRIVATE KEY---   ",  # مسافات في الآخر
    "-----BEGIN " + "A" * 200,       # اسم خوارزمية طويل مبتور (من غير شرطات)
    "-----BEGIN " + "A" * 4000,      # أطول من حد السطر
)


@pytest.mark.parametrize("marker", TRUNCATED_MARKERS)
def test_truncated_begin_marker_followed_by_key_body_is_redacted(marker):
    body = _body("TR")
    text = f"head line\n{marker}\n{body}\n[app] done\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text.startswith("head line\n")
    assert report.text.count(PRIVATE_KEY_TOKEN) == 1
    assert "[app] done" not in report.text  # fail-closed: الباقي كله بيتغطى


def test_truncated_marker_with_a_complete_end_still_closes():
    body = _body("TE")
    text = f"{_line('TM')}\n-----BEGIN PRIVATE KEY---\n{body}\n-----END PRIVATE KEY-----\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{_line('TM')}\n{PRIVATE_KEY_TOKEN}\ntail\n"


def test_truncated_marker_with_body_on_the_same_line():
    body = _body("TS", lines=1)
    text = f"-----BEGIN PRIVATE KEY--- {body}\nnext line\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    # مفيش END خالص → fail-closed لآخر النص.
    assert report.text == PRIVATE_KEY_TOKEN


def test_truncated_marker_longer_than_the_line_limit_is_redacted():
    body = _body("TL")
    text = "-----BEGIN " + "Z" * (MAX_MARKER_LINE + 50) + "\n" + body + "\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_truncated_end_marker_does_not_prove_closure():
    body = _body("TZ")
    text = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY---\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


# =============================================================================
# 2) نصوص عادية شبه العلامة: ما بتتنقّاش
# =============================================================================

ORDINARY_TEXT = (
    "prefix -----BEGIN without the rest of the marker",
    "the flag is -----BEGIN then a space",
    "log line -----BEGIN is how the header starts",
    "-----BEGIN NOT A KEY----- content -----END NOT A KEY-----",
    "-----BEGIN CERTIFICATE-----\nMIIBcertbody\n-----END CERTIFICATE-----\n",
    "-----BEGIN PUBLIC KEY-----\nMIIBpubbody\n-----END PUBLIC KEY-----\n",
    "-----BEGIN EC PARAMETERS-----\nBggqbody\n-----END EC PARAMETERS-----\n",
    "docs mention PRIVATE KEY----- without a BEGIN",
    "the log says BEGIN and END but has no markers",
    "note -----BEGIN x marks nothing here",
    "note -----BEGIN documentation for this flag",
    "the line says -----BEGIN logline and stops",
    "-----END PRIVATE KEY-----",
    "",
    "no markers at all",
)


@pytest.mark.parametrize("text", ORDINARY_TEXT)
def test_ordinary_text_is_untouched(text):
    assert redact_text(text) == text


def test_documented_false_positive_key_word_in_prose():
    """
    False positive متعمّد ومعلن: سياسة العلامات المبتورة بتعتبر أي كلمة من
    مفردات المفاتيح (KEY) بعد علامة مبتورة سبب كافي للتنقية. النص ده مش
    مفتاح، بس شكله علامة ناقصة وفيها KEY، فبيتنقّى — وده اتجاه آمن (زيادة
    تنقية، مش تسريب).
    """
    for text in (
        "use -----BEGIN YOUR KEY HERE in the docs",
        "openssl req -new -key x.pem  # -----BEGIN YOUR KEY HERE\n",
    ):
        output = redact_text(text)
        assert output != text
        assert "YOUR KEY HERE" not in output
        assert PRIVATE_KEY_TOKEN in output


# =============================================================================
# 3) آلاف العلامات في سطر واحد
# =============================================================================


def _timed_apply(scanner: PrivateKeyScanner, text: str) -> float:
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        scanner.apply(text)
        best = min(best, time.perf_counter() - started)
    return best


def test_thousands_of_markers_on_one_line_stay_linear():
    """كل علامة كانت بتعيد البحث عن آخر السطر: O(n²). دلوقتي خطية."""
    scanner = PrivateKeyScanner()
    small = "-----BEGIN PRIVATE KEY----- aGVsbG8= " * 1000
    large = "-----BEGIN PRIVATE KEY----- aGVsbG8= " * 8000

    small_time = _timed_apply(scanner, small)
    large_time = _timed_apply(scanner, large)

    # 8x البيانات. الخطي ≈ 8x، التربيعي ≈ 64x. الحد 20x بيسيب هامش للـnoise.
    assert large_time < small_time * 20, f"{large_time / small_time:.1f}x لـ8x بيانات"
    assert large_time < 3.0, f"{large_time:.2f}s لأقل من 300KB"


def test_thousands_of_truncated_markers_on_one_line_stay_linear():
    scanner = PrivateKeyScanner()
    small = "-----BEGIN PRIVATE KEY--- MIIEbody " * 1000
    large = "-----BEGIN PRIVATE KEY--- MIIEbody " * 8000

    small_time = _timed_apply(scanner, small)
    large_time = _timed_apply(scanner, large)

    assert large_time < small_time * 20, f"{large_time / small_time:.1f}x لـ8x بيانات"
    assert large_time < 3.0, f"{large_time:.2f}s لأقل من 300KB"


def test_many_long_labels_on_one_line():
    scanner = PrivateKeyScanner()
    text = ("-----BEGIN " + "A" * 200 + " PRIVATE KEY----- x ") * 2000

    started = time.perf_counter()
    output, count = scanner.apply(text)
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0, f"{elapsed:.2f}s"
    assert count == 1
    assert output == PRIVATE_KEY_TOKEN
    assert "PRIVATE KEY----- x" not in output


def test_nested_markers_on_one_line():
    """علامات متداخلة كلها على سطر واحد، والسطر بينتهي بعلامة كاملة."""
    segments = ["OUTERSEG1", "INNERSEG1", "OUTERSEG2"]
    text = (
        "-----BEGIN PRIVATE KEY----- " + segments[0] + " "
        "-----BEGIN EC PRIVATE KEY----- " + segments[1] + " "
        "-----END EC PRIVATE KEY----- " + segments[2] + " "
        "-----END PRIVATE KEY-----"
    )
    assert "\n" not in text

    report = Redactor().redact(text)

    for segment in segments:
        assert segment not in report.text
    assert report.text == PRIVATE_KEY_TOKEN


def test_malformed_nested_markers_on_one_line():
    """التداخل وفيه علامة مبتورة على نفس السطر: fail-closed لآخر النص."""
    segments = ["MALOUT1", "MALIN1", "MALOUT2"]
    text = (
        "-----BEGIN PRIVATE KEY----- " + segments[0] + " "
        "-----BEGIN PRIVATE KEY--- " + segments[1] + " "
        "-----END PRIVATE KEY----- " + segments[2]
    )
    assert "\n" not in text

    report = Redactor().redact(text)

    # العلامة الداخلية مبتورة → مفتوحة، والـEND الوحيد بيقفل مستوى واحد بس
    # → العمق لسه 1 في آخر النص → fail-closed لآخر النص.
    for segment in segments:
        assert segment not in report.text
    assert report.text == PRIVATE_KEY_TOKEN


def test_many_keys_on_one_line_all_redacted():
    """
    200 مفتاح على سطر واحد: كل مفتاح بيتقفل لوحده وبيطلع توكن، ومفيش جسم
    ظاهر. (قبل إصلاح السطر الواحد كانت النتيجة توكن واحد للنص كله.)
    """
    scanner = PrivateKeyScanner()
    bodies = [_line(f"MK{index:02d}") for index in range(200)]
    text = " ".join(
        f"-----BEGIN PRIVATE KEY----- {body} -----END PRIVATE KEY-----" for body in bodies
    )

    output, count = scanner.apply(text)

    assert count == 200
    assert output.count(PRIVATE_KEY_TOKEN) == 200
    for body in bodies:
        assert body not in output


# =============================================================================
# 4) مفاتيح كاملة كانت بتتسرب: PGP
# =============================================================================


def test_pgp_private_key_block_is_redacted():
    """اسم PGP PRIVATE KEY BLOCK مش بينتهي بـPRIVATE KEY----- وكان بيتسرب."""
    body = _body("PG")
    text = (
        f"head\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n{body}\n"
        f"-----END PGP PRIVATE KEY BLOCK-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}\ntail\n"


# =============================================================================
# 5) الذاكرة: الشرائح والناتج O(n)، والحالة المؤقتة O(1)
# =============================================================================


def _peak_for(text: str) -> int:
    scanner = PrivateKeyScanner()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        scanner.apply(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return peak - before


def test_peak_memory_is_two_copies_not_constant():
    """
    أسوأ حالة: نص كبير جدًا ومفتاح واحد في آخره. الشرائح بتحمل نسخة من كل
    المحتوى، والناتج نسخة تانية → peak ≈ 2x حجم الإدخال. مش O(1).
    """
    plain = "log line with some ordinary text in it and no markers at all\n"
    key = f"-----BEGIN PRIVATE KEY-----\n{_line('MM')}\n-----END PRIVATE KEY-----\n"
    text = plain * 8000 + key
    assert len(text) > 400_000

    peak = _peak_for(text)

    assert peak < 2.6 * len(text), f"peak={peak} bytes لنص={len(text)} حرف"
    assert peak > 1.5 * len(text), "لازم تكون فيه نسختين: الشرائح + الناتج"


def test_peak_memory_grows_linearly_with_the_text():
    plain = "log line with some ordinary text in it and no markers at all\n"
    key = f"-----BEGIN PRIVATE KEY-----\n{_line('ML')}\n-----END PRIVATE KEY-----\n"
    small = plain * 2000 + key
    large = plain * 8000 + key

    small_peak = _peak_for(small)
    large_peak = _peak_for(large)

    # 4x نص → الذاكرة حوالي 4x (خطية)، مش 16x.
    assert large_peak < small_peak * 6, f"{large_peak / small_peak:.1f}x لـ4x نص"


def test_no_extra_memory_when_there_is_no_marker():
    text = "log line with some ordinary text and no markers at all\n" * 5000
    # مفيش نسخ خالص: الزيادة أصغر بكتير جدًا من حجم النص.
    assert _peak_for(text) < 0.1 * len(text)


def test_working_state_is_constant_for_many_markers():
    """علامات كتير في سطر واحد ما بتزوّدش الحالة المؤقتة: الناتج توكن واحد."""
    text = "-----BEGIN PRIVATE KEY----- aGVsbG8= " * 5000
    output, count = PrivateKeyScanner().apply(text)

    assert count == 1
    assert output == PRIVATE_KEY_TOKEN
    assert len(output) < 100
