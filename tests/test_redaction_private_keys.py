"""
tests/test_redaction_private_keys.py
-----------------------------------------------------------------------------
اختبارات إصلاح مراجعة Sprint 1B: تسريب المفاتيح الخاصة الأطول من 8000 حرف.

المشكلة القديمة: قاعدة الـ PEM كانت نمطًا نمطيًا بسقف 8000 حرف، فمفتاح أطول
من كده كان بيتنقى أول جزء منه بس والباقي يفضل ظاهر. الاختبارات هنا بتقطع
جسم المفتاح لأجزاء وبتتأكد إن مفيش أي جزء منه ظاهر بعد التنقية — مش أول
8000 حرف بس.

كل المفاتيح هنا مولَّدة في الاختبار نفسه (base64 وهمي) — مفيش أي مفتاح حقيقي.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import string
import time

import pytest

from redaction import Redactor, redact_text
from redaction.private_keys import PRIVATE_KEY_TOKEN, PrivateKeyScanner

_ALPHABET = string.ascii_letters + string.digits + "+/"


def _body(chars: int, width: int = 64) -> str:
    """جسم PEM وهمي (base64) بطول محدد، مقسّم سطور بعرض PEM المعتاد."""
    raw = "".join(_ALPHABET[index % len(_ALPHABET)] for index in range(chars))
    return "\n".join(raw[start:start + width] for start in range(0, len(raw), width))


def _chunks(text: str, size: int = 64, limit: int = 40) -> list:
    """عيّنات متفرقة من جسم المفتاح (البداية، الوسط، النهاية) للتحقق من التسريب."""
    stripped = [line for line in text.splitlines() if line]
    if not stripped:
        return []
    picks = [stripped[0], stripped[len(stripped) // 2], stripped[-1]]
    return [chunk[:size] for chunk in picks if len(chunk) >= size][:limit]


def _assert_no_part_visible(key_body: str, output: str) -> None:
    for line in key_body.splitlines():
        if len(line) >= 16:
            assert line not in output, "جزء من جسم المفتاح لسه ظاهر في المخرجات"


# =============================================================================
# 1) المفتاح المغلق الأطول من 8000 حرف
# =============================================================================


@pytest.mark.parametrize("body_chars", [8001, 12000, 40000])
def test_closed_pem_longer_than_the_old_limit_is_fully_redacted(body_chars):
    key_body = _body(body_chars)
    text = (
        "[build] reading deploy key\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        f"{key_body}\n"
        "-----END RSA PRIVATE KEY-----\n"
        "[build] step 4/4 done\n"
    )

    report = Redactor().redact(text)

    _assert_no_part_visible(key_body, report.text)
    # حتى الجزء اللي بعد أول 8000 حرف (اللي كان بيتسرب قبل الإصلاح).
    last_line = key_body.splitlines()[-1]
    if len(last_line) >= 16:
        assert last_line not in report.text
    assert report.counts.get("private_key") == 1
    assert PRIVATE_KEY_TOKEN in report.text
    # السياق غير الحساس بيفضل موجود على الجانبين.
    assert "[build] reading deploy key" in report.text
    assert "[build] step 4/4 done" in report.text


def test_exactly_at_the_old_boundary_and_beyond():
    for body_chars in (7999, 8000, 8002):
        key_body = _body(body_chars)
        text = f"-----BEGIN PRIVATE KEY-----\n{key_body}\n-----END PRIVATE KEY-----"
        redacted = redact_text(text)
        _assert_no_part_visible(key_body, redacted)
        assert redacted.strip() == PRIVATE_KEY_TOKEN


# =============================================================================
# 2) مفتاح بلا END
# =============================================================================


def test_unterminated_pem_redacts_to_the_end_of_the_text():
    key_body = _body(30000)
    text = (
        "service started\n"
        "-----BEGIN PRIVATE KEY-----\n"
        f"{key_body}\n"
        "[build] step 4/4 done\n"
        "listening on :8080\n"
    )

    report = Redactor().redact(text)

    _assert_no_part_visible(key_body, report.text)
    assert PRIVATE_KEY_TOKEN in report.text
    # السياسة النهائية: مفيش END يعني النهاية مش مثبتة، فبيتنقى لآخر النص.
    assert "service started" in report.text
    assert "[build] step 4/4 done" not in report.text
    assert "listening on :8080" not in report.text


def test_unterminated_pem_that_runs_to_the_end_of_the_text():
    key_body = _body(20000)
    text = "head line\n-----BEGIN EC PRIVATE KEY-----\n" + key_body

    redacted = redact_text(text)

    _assert_no_part_visible(key_body, redacted)
    assert redacted.startswith("head line\n")
    assert redacted.rstrip().endswith(PRIVATE_KEY_TOKEN)


def test_unterminated_pem_with_base64_padding_lines():
    key_body = _body(9000 - 2) + "\n=="  # سطر فيه padding زي نهاية base64
    text = f"-----BEGIN PRIVATE KEY-----\n{key_body}\n[app] done\n"

    redacted = redact_text(text)

    _assert_no_part_visible(key_body, redacted)
    assert "[app] done" not in redacted  # fail-closed: مفيش END مثبت


# =============================================================================
# 3) مفاتيح كتير / كذا مفتاح في نفس النص
# =============================================================================


def test_pem_with_many_lines_is_fully_redacted():
    key_body = _body(500 * 64)  # 500 سطر
    text = f"-----BEGIN PRIVATE KEY-----\n{key_body}\n-----END PRIVATE KEY-----\ntail\n"

    redacted = redact_text(text)

    _assert_no_part_visible(key_body, redacted)
    assert "tail" in redacted


def test_two_keys_in_the_same_text_are_both_redacted():
    first_body = _body(9000)
    second_body = _body(15000)
    text = (
        "first key:\n"
        f"-----BEGIN RSA PRIVATE KEY-----\n{first_body}\n-----END RSA PRIVATE KEY-----\n"
        "middle text that must stay\n"
        f"-----BEGIN EC PRIVATE KEY-----\n{second_body}\n-----END EC PRIVATE KEY-----\n"
        "final line\n"
    )

    report = Redactor().redact(text)

    _assert_no_part_visible(first_body, report.text)
    _assert_no_part_visible(second_body, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 2
    assert report.counts["private_key"] == 2
    assert "middle text that must stay" in report.text
    assert "final line" in report.text


def test_ordinary_text_next_to_a_key_is_untouched():
    key_body = _body(9000)
    text = (
        "Traceback (most recent call last):\n"
        '  File "app.py", line 12, in <module>\n'
        "KeyError: 'PORT'\n"
        f"-----BEGIN PRIVATE KEY-----\n{key_body}\n-----END PRIVATE KEY-----\n"
        "diff --git a/.env b/.env\n-PORT=8000\n"
    )

    redacted = redact_text(text)

    _assert_no_part_visible(key_body, redacted)
    assert "Traceback (most recent call last):" in redacted
    assert "KeyError: 'PORT'" in redacted
    assert "diff --git a/.env b/.env" in redacted


# =============================================================================
# 4) idempotency
# =============================================================================


@pytest.mark.parametrize(
    "text",
    [
        f"-----BEGIN PRIVATE KEY-----\n{_body(12000)}\n-----END PRIVATE KEY-----",
        f"-----BEGIN PRIVATE KEY-----\n{_body(20000)}\ntail line",
        f"a\n-----BEGIN RSA PRIVATE KEY-----\n{_body(9000)}\n-----END RSA PRIVATE KEY-----\nb",
    ],
)
def test_private_key_redaction_is_idempotent(text):
    once = redact_text(text)
    twice = redact_text(once)

    assert twice == once
    assert Redactor().redact(once).counts.get("private_key") is None


# =============================================================================
# 5) الأداء ومنع ReDoS
# =============================================================================


def test_large_key_is_processed_quickly():
    key_body = _body(1_000_000)  # مليون حرف
    text = f"-----BEGIN PRIVATE KEY-----\n{key_body}\n-----END PRIVATE KEY-----\ntail\n"

    started = time.perf_counter()
    redacted = redact_text(text)
    elapsed = time.perf_counter() - started

    assert elapsed < 5.0, f"تنقية مفتاح ضخم بطيئة بشكل غير مقبول: {elapsed:.2f}s"
    _assert_no_part_visible(key_body, redacted)


def test_many_unterminated_keys_do_not_blow_up():
    # أسوأ حالة: علامات BEGIN كتير جدًا بلا END — كل واحدة لازم تتقدم للأمام.
    text = "".join(
        f"-----BEGIN PRIVATE KEY-----\nnot-base64-line-{index}\n" for index in range(2000)
    )

    started = time.perf_counter()
    redacted = redact_text(text)
    elapsed = time.perf_counter() - started

    assert elapsed < 3.0, f"حالة سيئة خدت وقت طويل: {elapsed:.2f}s"
    assert "PRIVATE KEY-----" not in redacted
    # أول BEGIN بلا END بينهي المسح: بديل واحد والباقي كله متغطي.
    assert redacted == PRIVATE_KEY_TOKEN


def test_almost_key_text_without_a_marker_is_untouched():
    text = "the string PRIVATE KEY----- appears here without a BEGIN marker"

    started = time.perf_counter()
    redacted = redact_text(text)
    elapsed = time.perf_counter() - started

    assert redacted == text
    assert elapsed < 0.5


# =============================================================================
# 6) الماسح قابل للاستبدال، ومفيش اعتماد على النمط القديم
# =============================================================================


def test_scanner_is_pluggable():
    class _CountingScanner(PrivateKeyScanner):
        def apply(self, text):
            cleaned, hits = super().apply(text)
            return cleaned, hits * 10  # عدّاد مختلف، نفس السلوك

    redactor = Redactor(scanners=(_CountingScanner(),))
    report = redactor.redact(f"-----BEGIN PRIVATE KEY-----\n{_body(9000)}\n-----END PRIVATE KEY-----")

    assert report.counts["private_key"] == 10
    assert PRIVATE_KEY_TOKEN in report.text


def test_pem_is_no_longer_handled_by_a_length_capped_pattern():
    """القاعدة النمطية القديمة كانت بسقف 8000؛ لازم مفيش قاعدة PEM نمطية خالص."""
    from redaction import DEFAULT_RULES

    assert all("PRIVATE KEY" not in rule.pattern.pattern for rule in DEFAULT_RULES)


def test_search_window_boundary_fails_closed(monkeypatch):
    """لو END بره نافذة البحث: يتنقى لآخر النص (fail-closed)، مش جزء منه."""
    from redaction import private_keys

    monkeypatch.setattr(private_keys, "MAX_END_SEARCH_CHARS", 100)
    key_body = _body(500)
    text = f"head\n-----BEGIN PRIVATE KEY-----\n{key_body}\n-----END PRIVATE KEY-----\n[app] done\n"

    redacted = redact_text(text)

    _assert_no_part_visible(key_body, redacted)
    assert redacted == f"head\n{PRIVATE_KEY_TOKEN}"
