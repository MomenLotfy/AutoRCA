"""
tests/test_redaction_pem_nested.py
-----------------------------------------------------------------------------
اختبارات الإغلاق النهائي لتسريبات الماسح التلاتة:

1) علامات BEGIN/END متداخلة: العمق بيتتبّع، والمفتاح ما بيتقفلش غير لما العمق
   يرجع صفر — فجسم المفتاح الخارجي اللي بعد END الداخلي بيتنقى برضه.
2) علامات بحروف صغيرة أو مختلطة: BEGIN/begin/Begin كلهم بيتعرّفوا عليهم.
3) أسماء خوارزمية أطول من 32 حرف: مفيش سقف على اسم الخوارزمية.

كل جسم مفتاح هنا مولَّد في الاختبار بسطور مميزة، والتحقق على ظهور أي سطر من
أي جسم في المخرجات — مش على وجود أو غياب العلامات.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import time

import pytest

from redaction import Redactor, redact_text
from redaction.private_keys import MAX_END_SEARCH_CHARS, MAX_MARKER_LINE, PRIVATE_KEY_TOKEN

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


def _pem(begin: str, body: str, end: str) -> str:
    return f"{begin}\n{body}\n{end}"


# =============================================================================
# 1) علامات متداخلة
# =============================================================================


def test_nested_inner_end_first_still_redacts_the_rest_of_the_outer_body():
    outer_a, inner, outer_b = _body("OA"), _body("IN"), _body("OB")
    text = (
        "start\n"
        + _pem("-----BEGIN RSA PRIVATE KEY-----", outer_a, "-----BEGIN EC PRIVATE KEY-----")
        + "\n"
        + _pem(inner, "-----END EC PRIVATE KEY-----", outer_b)
        + "\n-----END RSA PRIVATE KEY-----\nend\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer-a": outer_a, "inner": inner, "outer-b": outer_b}, report.text)
    assert report.text == f"start\n{PRIVATE_KEY_TOKEN}\nend\n"
    assert report.counts["private_key"] == 1


def test_nested_markers_with_different_algorithm_names():
    outer, inner = _body("XA"), _body("XB")
    text = (
        "before\n"
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{outer}\n"
        f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{inner}\n-----END WHATEVER PRIVATE KEY-----\n"
        "-----END SOMETHING ELSE PRIVATE KEY-----\nafter\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer": outer, "inner": inner}, report.text)
    assert "before" in report.text and "after" in report.text
    assert report.text.count(PRIVATE_KEY_TOKEN) == 1


def test_nested_begin_without_inner_end_is_fail_closed_to_eof():
    outer, inner = _body("YA"), _body("YB")
    text = (
        "head\n"
        f"-----BEGIN PRIVATE KEY-----\n{outer}\n"
        f"-----BEGIN PRIVATE KEY-----\n{inner}\n"
        "-----END PRIVATE KEY-----\n"  # يقفل الداخلي بس
        "tail line\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer": outer, "inner": inner}, report.text)
    # العمق فضل 1 بعد الـ END الوحيد → fail-closed لآخر النص.
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}"


def test_nested_begin_with_no_end_at_all():
    outer, inner = _body("ZA"), _body("ZB")
    text = f"prefix\n-----BEGIN PRIVATE KEY-----\n{outer}\n-----BEGIN PRIVATE KEY-----\n{inner}\n"

    report = Redactor().redact(text)

    _assert_no_leak({"outer": outer, "inner": inner}, report.text)
    assert report.text == f"prefix\n{PRIVATE_KEY_TOKEN}"


def test_three_levels_of_nesting():
    level1, level2, level3 = _body("L1"), _body("L2"), _body("L3")
    text = (
        "a\n"
        f"-----BEGIN PRIVATE KEY-----\n{level1}\n"
        f"-----BEGIN PRIVATE KEY-----\n{level2}\n"
        f"-----BEGIN PRIVATE KEY-----\n{level3}\n-----END PRIVATE KEY-----\n"
        "-----END PRIVATE KEY-----\n"
        "-----END PRIVATE KEY-----\nb\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"l1": level1, "l2": level2, "l3": level3}, report.text)
    assert report.text == f"a\n{PRIVATE_KEY_TOKEN}\nb\n"


def test_extra_end_after_the_key_closed_does_not_break_anything():
    body = _body("EX")
    text = (
        f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"
        "-----END PRIVATE KEY-----\nafter\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text.startswith(PRIVATE_KEY_TOKEN)
    assert "after" in report.text


def test_lone_end_before_any_key_does_not_close_a_later_key():
    body = _body("LO")
    text = (
        "-----END RSA PRIVATE KEY-----\n"
        f"-----BEGIN PRIVATE KEY-----\n{body}\n"  # مفيش END للمفتاح ده
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    # الـ END اللي قبل المفتاح ما قفلوش، فالحالة fail-closed لآخر النص.
    assert report.text.endswith(PRIVATE_KEY_TOKEN)
    assert body.splitlines()[0] not in report.text


def test_independent_keys_after_a_closed_nested_key():
    outer, inner, first, second = _body("NA"), _body("NB"), _body("NC"), _body("ND")
    text = (
        f"-----BEGIN PRIVATE KEY-----\n{outer}\n"
        f"-----BEGIN PRIVATE KEY-----\n{inner}\n-----END PRIVATE KEY-----\n"
        f"-----END PRIVATE KEY-----\nmid\n"
        f"-----BEGIN PRIVATE KEY-----\n{first}\n-----END PRIVATE KEY-----\n"
        f"-----BEGIN RSA PRIVATE KEY-----\n{second}\n-----END RSA PRIVATE KEY-----\nend\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer": outer, "inner": inner, "first": first, "second": second}, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 3
    assert "mid" in report.text and "end" in report.text


# =============================================================================
# 2) حالة الحروف
# =============================================================================


@pytest.mark.parametrize(
    "begin, end",
    [
        ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
        ("-----begin private key-----", "-----end private key-----"),
        ("-----Begin Private Key-----", "-----End Private Key-----"),
        ("-----BEGIN PRIVATE KEY-----", "-----end private key-----"),
        ("-----bEgIn Rsa PrIvAtE kEy-----", "-----eNd rSa PrIvAtE kEy-----"),
    ],
)
def test_markers_are_case_insensitive(begin, end):
    body = _body("CS")
    text = f"pre\n{begin}\n{body}\n{end}\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


def test_ordinary_text_with_similar_words_is_untouched():
    for text in (
        "the log says BEGIN and END but has no markers",
        "-----BEGIN NOT A KEY----- content -----END NOT A KEY-----",
        "prefix -----BEGIN without the rest of the marker",
        "docs mention PRIVATE KEY----- without a BEGIN",
        "-----END PRIVATE KEY-----",
    ):
        assert redact_text(text) == text


# =============================================================================
# 3) أسماء خوارزمية طويلة
# =============================================================================


@pytest.mark.parametrize("name_length", [33, 60, 200, 1000])
def test_algorithm_names_longer_than_32_characters(name_length):
    name = "A" * name_length
    body = _body("LG")
    text = f"pre\n-----BEGIN {name} PRIVATE KEY-----\n{body}\n-----END {name} PRIVATE KEY-----\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


def test_different_long_names_between_begin_and_end():
    body = _body("DN")
    text = (
        f"-----BEGIN {'B' * 80} PRIVATE KEY-----\n{body}\n"
        f"-----END {'C' * 80} PRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\ntail\n"


def test_incomplete_long_marker_line_is_treated_as_an_open_key():
    """سطر BEGIN أطول من الحد بدون نهاية العلامة: مش نص آمن."""
    body = _body("IM")
    text = "head\n-----BEGIN " + "X" * (MAX_MARKER_LINE + 100) + "\n" + body + "\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text.startswith("head\n")
    assert report.text.count(PRIVATE_KEY_TOKEN) == 1


def test_long_marker_beyond_the_search_window_is_fail_closed():
    name = "D" * 300
    body = "\n".join(_line(f"BW{index:04d}") for index in range(6000))
    assert len(body) > MAX_END_SEARCH_CHARS
    text = f"pre\n-----BEGIN {name} PRIVATE KEY-----\n{body}\n-----END {name} PRIVATE KEY-----\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}"


# =============================================================================
# 4) الحالات الأساسية اللي لازم تفضل زي ما هي
# =============================================================================


def test_normal_closed_key_still_redacts_and_keeps_both_sides():
    body = _body("NM")
    text = f"before\n-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\nafter\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"before\n{PRIVATE_KEY_TOKEN}\nafter\n"


def test_unclosed_key_still_fails_closed():
    body = _body("UC")
    text = f"before\n-----BEGIN PRIVATE KEY-----\n{body}\nlog line after\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"before\n{PRIVATE_KEY_TOKEN}"


def test_key_larger_than_the_window_still_leaks_nothing():
    body = "\n".join(_line(f"WK{index:04d}") for index in range(5000))
    assert len(body) > MAX_END_SEARCH_CHARS
    text = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


@pytest.mark.parametrize(
    "text",
    [
        f"-----BEGIN PRIVATE KEY-----\n{_body('ID1')}\n-----END PRIVATE KEY-----",
        f"-----BEGIN PRIVATE KEY-----\n{_body('ID2')}\n-----BEGIN PRIVATE KEY-----\n{_body('ID3')}\n-----END PRIVATE KEY-----\n",
        "-----begin private key-----\n" + _body("ID4") + "\n-----END PRIVATE KEY-----\ntail",
    ],
)
def test_redaction_is_idempotent(text):
    once = redact_text(text)
    twice = redact_text(once)

    assert twice == once
    assert Redactor().redact(once).counts.get("private_key") is None


# =============================================================================
# 5) الأداء: آلاف العلامات المتداخلة والتالفة
# =============================================================================


def test_thousands_of_nested_markers_do_not_grow_quadratically():
    block = (
        "-----BEGIN PRIVATE KEY-----\n"
        + _line("PN1") + "\n"
        + "-----BEGIN PRIVATE KEY-----\n"
        + _line("PN2") + "\n"
        + "-----END PRIVATE KEY-----\n"
        + _line("PN3") + "\n"
        + "-----END PRIVATE KEY-----\n"
    )
    small = block * 1000
    large = block * 4000  # 4 أضعاف

    started = time.perf_counter()
    small_out, small_hits = Redactor().redact(small).text, None
    small_time = time.perf_counter() - started

    started = time.perf_counter()
    large_out = Redactor().redact(large).text
    large_time = time.perf_counter() - started

    assert small_out.count(PRIVATE_KEY_TOKEN) == 1000
    assert large_out.count(PRIVATE_KEY_TOKEN) == 4000
    assert large_time < max(small_time * 12, 2.0), (
        f"النمو أسرع من خطي: {small_time:.3f}s → {large_time:.3f}s"
    )


def test_thousands_of_malformed_markers_finish_quickly():
    # علامات مفتوحة بلا END، وعلامات ناقصة، ونصوص شبه علامات.
    text = "".join(
        f"-----BEGIN PRIVATE KEY-----\n{_line(f'MF{index:04d}')}\n"
        if index % 3
        else f"-----BEGIN not a real marker {index}\n"
        for index in range(6000)
    )

    started = time.perf_counter()
    redacted = redact_text(text)
    elapsed = time.perf_counter() - started

    assert elapsed < 3.0, f"حالة سيئة خدت وقت طويل: {elapsed:.2f}s"
    assert "MF0001" not in redacted
    assert redacted.count(PRIVATE_KEY_TOKEN) >= 1
