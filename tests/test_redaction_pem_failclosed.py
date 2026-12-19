"""
tests/test_redaction_pem_failclosed.py
-----------------------------------------------------------------------------
اختبارات سياسة fail-closed النهائية للمفاتيح الخاصة (PEM).

السياسة: علامة BEGIN معناها إن المفتاح بدأ؛ ولو علامة END مش موجودة جوه نافذة
البحث، بيتنقى كل اللي من BEGIN لآخر النص. مفيش افتراض إن المفتاح خلص عند أول
سطر مش base64، ومفيش أي حالة بيفضل فيها جزء من جسم المفتاح ظاهر.

كل جسم مفتاح هنا مولَّد في الاختبار بسطور مميزة (فريدة)، والتحقق بيتم على
ظهور أي سطر من الجسم في المخرجات — مش على وجود أو غياب العلامات.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import time

import pytest

from redaction import Redactor, redact_text
from redaction.private_keys import (
    MAX_END_SEARCH_CHARS,
    PRIVATE_KEY_TOKEN,
    PrivateKeyScanner,
)

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _line(tag: str, width: int = 64) -> str:
    """سطر جسم مميز وفريد (base64 charset) عشان التحقق يكون قاطع."""
    seed = f"{tag}-".encode().hex().upper()[:8]
    body = "".join(_ALPHABET[(index + int(seed, 16)) % len(_ALPHABET)] for index in range(width - len(seed)))
    return f"{seed}{body}"[:width]


def _body(lines: int, tag: str, width: int = 64) -> str:
    return "\n".join(_line(f"{tag}{index:04d}", width) for index in range(lines))


def _assert_no_body_line(key_body: str, output: str, where: str = "المخرجات") -> None:
    for line in key_body.splitlines():
        assert line not in output, f"سطر من جسم المفتاح ظاهر في {where}: {line[:12]}…"


# =============================================================================
# 1) المفتاح المغلق الأكبر من نافذة البحث
# =============================================================================


def test_closed_key_larger_than_the_search_window_leaks_nothing():
    # 6000 سطر ≈ 384,000 حرف: الـ END بعيد عن النافذة (262,144).
    key_body = _body(6000, "BIG")
    assert len(key_body) > MAX_END_SEARCH_CHARS
    text = f"before\n-----BEGIN PRIVATE KEY-----\n{key_body}\n-----END PRIVATE KEY-----\nafter\n"

    report = Redactor().redact(text)

    _assert_no_body_line(key_body, report.text)
    assert report.text.startswith("before\n")
    assert report.text.count(PRIVATE_KEY_TOKEN) == 1
    # النص اللي بعد المفتاح اتشمله التنقية: مفيش طريقة نثبت بيها نهاية المفتاح
    # جوه النافذة، فالقرار fail-closed.
    assert "after" not in report.text


def test_key_exceeding_the_window_with_unexpected_content_inside():
    key_body = _body(5000, "MIX")
    parts = key_body.splitlines()
    malformed = "\n".join(parts[:200] + ["### not base64 at all ###"] + parts[200:])
    text = f"head\n-----BEGIN RSA PRIVATE KEY-----\n{malformed}\n-----END RSA PRIVATE KEY-----\ntail\n"

    report = Redactor().redact(text)

    _assert_no_body_line(key_body, report.text)
    assert "### not base64 at all ###" not in report.text
    assert report.text.startswith("head\n")


# =============================================================================
# 2) المفتاح غير المغلق (كان بيسرّب قبل الإصلاح)
# =============================================================================


def test_unclosed_key_with_a_non_base64_line_followed_by_more_base64():
    """الحالة اللي كانت بتسرّب: سطر غريب في النص، وبعده base64 تاني."""
    first = _body(150, "FIRST")
    second = _body(150, "SECOND")
    text = (
        "start of log\n"
        f"-----BEGIN PRIVATE KEY-----\n{first}\n"
        "NOT-BASE64-MARKER-LINE\n"
        f"{second}\n"
        "end of log\n"
    )

    report = Redactor().redact(text)

    _assert_no_body_line(first, report.text)
    _assert_no_body_line(second, report.text)
    assert "NOT-BASE64-MARKER-LINE" not in report.text
    assert report.text == f"start of log\n{PRIVATE_KEY_TOKEN}"


def test_unclosed_key_running_to_the_end_of_the_text():
    key_body = _body(400, "EOT")
    text = f"prefix line\n-----BEGIN EC PRIVATE KEY-----\n{key_body}"

    report = Redactor().redact(text)

    _assert_no_body_line(key_body, report.text)
    assert report.text == f"prefix line\n{PRIVATE_KEY_TOKEN}"


def test_unclosed_key_with_pem_headers():
    key_body = _body(200, "HDR")
    text = (
        "log before\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n"
        "\n"
        f"{key_body}\n"
    )

    report = Redactor().redact(text)

    _assert_no_body_line(key_body, report.text)
    assert "Proc-Type" not in report.text
    assert "DEK-Info" not in report.text
    assert report.text == f"log before\n{PRIVATE_KEY_TOKEN}"


def test_more_than_one_begin_inside_unclosed_content():
    first = _body(100, "NEST")
    second = _body(100, "INNR")
    text = (
        "before\n"
        f"-----BEGIN PRIVATE KEY-----\n{first}\n"
        f"-----BEGIN RSA PRIVATE KEY-----\n{second}\n"
        "trailing text\n"
    )

    report = Redactor().redact(text)

    _assert_no_body_line(first, report.text)
    _assert_no_body_line(second, report.text)
    assert "trailing text" not in report.text
    assert report.text == f"before\n{PRIVATE_KEY_TOKEN}"


# =============================================================================
# 3) أكتر من مفتاح مغلق، والنص العادي قبل المفتاح
# =============================================================================


def test_two_closed_keys_are_both_redacted_and_the_text_between_them_stays():
    first = _body(200, "ONE")
    second = _body(300, "TWO")
    text = (
        "line before\n"
        f"-----BEGIN RSA PRIVATE KEY-----\n{first}\n-----END RSA PRIVATE KEY-----\n"
        "middle line kept\n"
        f"-----BEGIN EC PRIVATE KEY-----\n{second}\n-----END EC PRIVATE KEY-----\n"
        "line after\n"
    )

    report = Redactor().redact(text)

    _assert_no_body_line(first, report.text)
    _assert_no_body_line(second, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 2
    assert "line before" in report.text
    assert "middle line kept" in report.text
    assert "line after" in report.text


def test_text_before_the_key_is_preserved_exactly():
    key_body = _body(150, "PRE")
    before = "Traceback (most recent call last):\n  File \"app.py\", line 12\nKeyError: 'PORT'\n"
    text = f"{before}-----BEGIN PRIVATE KEY-----\n{key_body}\n-----END PRIVATE KEY-----\n[build] done\n"

    report = Redactor().redact(text)

    assert report.text.startswith(before)
    _assert_no_body_line(key_body, report.text)
    assert "[build] done" in report.text


def test_text_without_a_valid_begin_is_unchanged():
    for text in (
        "the words PRIVATE KEY----- without BEGIN",
        "-----END RSA PRIVATE KEY-----\nafter",
        "-----BEGIN SOMETHING ELSE-----\nAAAA\n-----END SOMETHING ELSE-----",
        "ordinary log line with base64 AAAAbbbbCCCCdddd",
    ):
        assert redact_text(text) == text


# =============================================================================
# 4) حدود النافذة
# =============================================================================


def test_end_inside_the_window_is_used_and_end_outside_fails_closed():
    body = _body(100, "WIN")
    # END جوه النافذة: النص اللي بعده بيفضل.
    inside = (
        f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"
        "kept after close\n"
    )
    report_inside = Redactor().redact(inside)
    _assert_no_body_line(body, report_inside.text)
    assert "kept after close" in report_inside.text

    # END بره النافذة: بيتنقى لآخر النص.
    far_body = _body(5000, "FAR")
    outside = f"-----BEGIN PRIVATE KEY-----\n{far_body}\n-----END PRIVATE KEY-----\nremoved too\n"
    report_outside = Redactor().redact(outside)
    _assert_no_body_line(far_body, report_outside.text)
    assert "removed too" not in report_outside.text


def test_window_boundary_is_respected_exactly(monkeypatch):
    from redaction import private_keys

    monkeypatch.setattr(private_keys, "MAX_END_SEARCH_CHARS", 200)
    scanner = PrivateKeyScanner()

    filler = "A" * 100
    just_inside = f"-----BEGIN PRIVATE KEY-----\n{filler}\n-----END PRIVATE KEY-----\ntail"
    just_outside = f"-----BEGIN PRIVATE KEY-----\n{filler}\n{filler}\n{filler}\n-----END PRIVATE KEY-----\ntail"

    cleaned_inside, hits_inside = scanner.apply(just_inside)
    cleaned_outside, hits_outside = scanner.apply(just_outside)

    assert hits_inside == 1 and cleaned_inside.endswith("tail")
    assert hits_outside == 1
    assert cleaned_outside == PRIVATE_KEY_TOKEN  # fail-closed: مفيش END جوه النافذة
    assert "A" * 50 not in cleaned_outside


# =============================================================================
# 5) idempotency
# =============================================================================


@pytest.mark.parametrize(
    "text",
    [
        f"-----BEGIN PRIVATE KEY-----\n{_body(200, 'ID1')}\n-----END PRIVATE KEY-----",
        f"x\n-----BEGIN PRIVATE KEY-----\n{_body(200, 'ID2')}\nnot base64\n{_body(50, 'ID3')}\n",
        f"a\n-----BEGIN RSA PRIVATE KEY-----\n{_body(50, 'ID4')}\n-----END RSA PRIVATE KEY-----\nb",
    ],
)
def test_redaction_is_idempotent(text):
    once = redact_text(text)
    twice = redact_text(once)

    assert twice == once
    assert Redactor().redact(once).counts.get("private_key") is None


# =============================================================================
# 6) الأداء والتكلفة
# =============================================================================


def test_adversarial_many_begin_markers_with_end_markers():
    """أسوأ حالة عدد علامات: كل BEGIN ليه END قريب — لازم تفضل خطية."""
    block = "-----BEGIN PRIVATE KEY-----\n" + _line("M0") + "\n-----END PRIVATE KEY-----\n"
    text = "padding line\n" * 100 + block * 5000

    started = time.perf_counter()
    report = Redactor().redact(text)
    elapsed = time.perf_counter() - started

    assert report.text.count(PRIVATE_KEY_TOKEN) == 5000
    assert elapsed < 3.0, f"عدد كبير من العلامات خد وقت طويل: {elapsed:.2f}s"


def test_adversarial_many_begin_markers_without_end_markers():
    """علامات BEGIN كتير بلا END: المسح بيتوقف عند أول واحدة، فمفيش تكرار."""
    text = "".join(f"-----BEGIN PRIVATE KEY-----\n{_line(f'N{i:04d}')}\n" for i in range(5000))

    started = time.perf_counter()
    report = Redactor().redact(text)
    elapsed = time.perf_counter() - started

    assert report.text == PRIVATE_KEY_TOKEN
    assert elapsed < 3.0, f"عدد كبير من العلامات غير المغلقة خد وقت طويل: {elapsed:.2f}s"


def test_large_text_scales_without_quadratic_behaviour():
    block = "-----BEGIN PRIVATE KEY-----\n" + _body(40, "SC") + "\n-----END PRIVATE KEY-----\n"
    small = ("context line\n" + block) * 500
    large = ("context line\n" + block) * 2000  # 4 أضعاف الحجم

    started = time.perf_counter()
    Redactor().redact(small)
    small_time = time.perf_counter() - started

    started = time.perf_counter()
    Redactor().redact(large)
    large_time = time.perf_counter() - started

    assert large_time < max(small_time * 12, 1.0), (
        f"التكلفة بتزيد أسرع من الحجم: {small_time:.3f}s → {large_time:.3f}s"
    )
