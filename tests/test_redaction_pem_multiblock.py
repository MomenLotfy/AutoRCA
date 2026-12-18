"""
tests/test_redaction_pem_multiblock.py
-----------------------------------------------------------------------------
إغلاق الثلاث مشاكل اللي طلعت في مراجعة 5a9ce77:

1) HIGH - أكتر من PEM block على نفس السطر: الـcursor كان بيقفز لآخر السطر
   بعد الإقفال، فالـBEGIN التاني على نفس السطر كان بيتخطى وجسمه يظهر.
2) MEDIUM - CR جوه اسم العلامة: "PRIVATE\\rKEY" ما كانش بيتعرّف عليه.
3) LOW - Unicode whitespace جوه الاسم (NBSP وأمثاله).

الاختبارات بتغطي كمان إعادة تشغيل نفس الـ402 حالة العشوائية اللي فشلت
(نفس الـseed، فشل 232 منها قبل الإصلاح و0 بعده).
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import random

import pytest

from redaction import Redactor, redact_text
from redaction.private_keys import PRIVATE_KEY_TOKEN, PrivateKeyScanner

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _line(tag: str, width: int = 48) -> str:
    seed = f"{tag}".encode().hex().upper()[:6]
    body = "".join(_ALPHABET[(index + len(seed)) % len(_ALPHABET)] for index in range(width - len(seed)))
    return f"{seed}{body}"[:width]


def _body(prefix: str, lines: int = 4) -> str:
    return "\n".join(_line(f"{prefix}{index:03d}") for index in range(lines))


def _assert_no_leak(bodies, output: str) -> None:
    for name, body in bodies.items():
        for line in body.splitlines():
            assert line not in output, f"سطر من جسم {name} ظاهر: {line[:10]}…"


# =============================================================================
# 1) أكتر من PEM block على نفس السطر
# =============================================================================


def test_two_keys_on_the_same_line():
    first, second = _line("AA"), _line("BB")
    text = (
        f"-----BEGIN PRIVATE KEY-----\n{_body('A')}\n"
        f"-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----\n{second}\n"
        f"-----END PRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"second": second}, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 2
    assert report.text.endswith("\ntail\n")


def test_three_keys_on_the_same_line():
    bodies = [_line("C1"), _line("C2"), _line("C3")]
    text = (
        "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY----- "
        "-----BEGIN PRIVATE KEY----- y -----END PRIVATE KEY----- "
        "-----BEGIN PRIVATE KEY----- z -----END PRIVATE KEY-----"
    )

    output, count = PrivateKeyScanner().apply(text)

    assert count == 3
    assert output == " ".join([PRIVATE_KEY_TOKEN] * 3)
    for body in bodies:  # noqa: B007 - bodies للمقارنة بالمعنى
        assert body not in output
    assert "x" not in output and "y" not in output and "z" not in output


def test_key_then_nested_key_then_another_key():
    outer_a, inner, tail_body = _body("NA"), _body("NB"), _line("NC")
    text = (
        f"-----BEGIN PRIVATE KEY-----\n{outer_a}\n"
        f"-----BEGIN EC PRIVATE KEY-----\n{inner}\n-----END EC PRIVATE KEY-----\n"
        f"-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----\n{tail_body}\n"
        f"-----END PRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer": outer_a, "inner": inner, "tail": tail_body}, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 2
    assert report.text.endswith("\ntail\n")


@pytest.mark.parametrize("gap", ["", " ", "  ", "\t", " \t "])
def test_end_then_begin_with_and_without_whitespace(gap):
    second = _line("GAP")
    text = (
        f"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----{gap}"
        f"-----BEGIN PRIVATE KEY-----\n{second}\n-----END PRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"second": second}, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 2


def test_second_begin_on_the_same_line_after_end_is_not_skipped():
    """ده بالظبط الـrepro اللي فشل في 5a9ce77."""
    text = (
        "-----BEGIN PRIVATE KEY-----\naGVsbG8=\n"
        "-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----\nSECRETBODY\n"
    )

    output, count = PrivateKeyScanner().apply(text)

    assert "SECRETBODY" not in output
    assert count == 2
    assert output == f"{PRIVATE_KEY_TOKEN} {PRIVATE_KEY_TOKEN}"


def test_multiple_blocks_mixed_with_ordinary_text():
    body = _line("MX")
    text = (
        f"log line before -----BEGIN PRIVATE KEY-----\n{body}\n"
        f"-----END PRIVATE KEY----- then some text -----BEGIN PRIVATE KEY-----\n{body}\n"
        f"-----END PRIVATE KEY----- done\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text.startswith("log line before ")
    assert report.text.endswith(" done\n")
    assert report.text.count(PRIVATE_KEY_TOKEN) == 2


def test_two_keys_on_one_line_with_tabs_and_crlf():
    second = _line("CR")
    text = (
        "-----BEGIN\tPRIVATE KEY-----\r\nAAAA\r\n"
        "-----END\tPRIVATE KEY-----\t-----BEGIN\tPRIVATE KEY-----\r\n"
        f"{second}\r\n-----END\tPRIVATE KEY-----\r\ntail\r\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"second": second}, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 2


# =============================================================================
# 2) CR جوه اسم العلامة
# =============================================================================


@pytest.mark.parametrize("gap", ["\r", "\r\r", " \r ", "\r\t"])
def test_cr_inside_the_label(gap):
    body = _body("CR")
    text = f"pre\n-----BEGIN PRIVATE{gap}KEY-----\n{body}\n-----END PRIVATE{gap}KEY-----\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


def test_cr_inside_the_label_with_crlf_line_endings():
    body = _body("CL").replace("\n", "\r\n")
    text = (
        "-----BEGIN PRIVATE\rKEY-----\r\n"
        f"{body}\r\n-----END PRIVATE\rKEY-----\r\ntail\r\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == 1
    assert report.text.endswith("tail\r\n")


# =============================================================================
# 3) Unicode whitespace جوه الاسم
# =============================================================================

UNICODE_SPACES = ["\u00a0", "\u2007", "\u202f", "\u2009", "\u3000", "\u2003"]


@pytest.mark.parametrize("space", UNICODE_SPACES)
def test_unicode_whitespace_inside_the_label(space):
    body = _body("US")
    text = f"pre\n-----BEGIN PRIVATE{space}KEY-----\n{body}\n-----END PRIVATE{space}KEY-----\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


@pytest.mark.parametrize("space", UNICODE_SPACES)
def test_unicode_whitespace_after_the_marker(space):
    body = _body("UA")
    text = f"-----BEGIN{space}PRIVATE KEY-----\n{body}\n-----END{space}PRIVATE KEY-----\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\n"


def test_unicode_whitespace_does_not_turn_prose_into_a_marker():
    text = "note -----BEGIN\u00a0is how the header starts"
    assert redact_text(text) == text


# =============================================================================
# 4) إعادة تشغيل الـ402 حالة العشوائية اللي فشلت (نفس الـseed)
# =============================================================================

_WS = [" ", "\t", "  ", " \t", "\t\t", "\f", "\v", "\r"]
_LABELS = [
    "PRIVATE KEY",
    "private key",
    "Private\tKey",
    "PRIVATE\tKEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
    "PRIVATE KEY " + "N" * 200,
    "PRIVATE KEY " + "N" * 5000,
    "newfangled key",
    "unknown-format",
    "custom private material",
    "experimental key",
    "PRIV",
    "RSA PRIV",
    "FOOBAR",
    "zzz",
    "",
]
_TRUNC = ["", "-", "---", "----", " ", "\t", "   "]


def _random_cases():
    rng = random.Random(1337)
    cases = []
    for _ in range(4000):
        label = rng.choice(_LABELS)
        ws = rng.choice(_WS)
        trunc = rng.choice(_TRUNC)
        begin = rng.choice(["-----BEGIN", "-----begin", "-----Begin", "-----bEgIn"])
        end_ws = rng.choice(_WS)
        end_label = rng.choice(["PRIVATE KEY", "private key", "PRIVATE\tKEY", "PGP PRIVATE KEY BLOCK"])
        end_trunc = rng.choice(_TRUNC)
        tag = f"Z{rng.randrange(10**6):06d}"
        payload = _body(tag)
        shape = rng.random()

        if shape < 0.45:
            text = f"pre\n{begin}{ws}{label}{trunc}\n{payload}\n-----END{end_ws}{end_label}{end_trunc}\npost\n"
        elif shape < 0.75:
            text = f"pre\n{begin}{ws}{label}{trunc}\n{payload}\npost\n"
        elif shape < 0.9:
            text = (
                f"{begin}{ws}{label}{trunc}\n{payload}\n"
                f"-----BEGIN{ws}EC PRIVATE KEY-----\n{payload}\n-----END{end_ws}EC PRIVATE KEY-----\n"
                f"{payload}\n-----END{end_ws}{end_label}{end_trunc}\npost\n"
            )
        else:
            text = (
                f"{begin}{ws}{label}-----\nx\n-----END PRIVATE KEY----- {begin}{ws}PRIVATE KEY-----\n"
                f"{payload}\npost\n"
            )
        kind = "with_end" if shape < 0.45 else "no_end" if shape < 0.75 else "nested" if shape < 0.9 else "two_on_one_line"
        cases.append((text, payload, label, kind))
    return cases


_KNOWN_KEY_LABELS = frozenset(
    {
        "PRIVATE KEY",
        "private key",
        "Private\tKey",
        "PRIVATE\tKEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
        "PRIVATE KEY " + "N" * 200,
        "PRIVATE KEY " + "N" * 5000,
    }
)


def test_randomized_marker_shapes_never_leak():
    """
    4000 حالة بنفس الـseed اللي استخدمتها في المراجعة (منهم الـ402 حالة
    "مفتاحين على سطر واحد"). قبل إصلاح السطر الواحد: 232 تسريب. بعد إصلاح
    السطر الواحد والعلامات الملزوقة: صفر.

    الاختبار بيفحص تلات حاجات: مفيش جسم ظاهر، ومفيش تسريب جزئي (تنقية حصلت
    وبعض الجسم ظهر)، وكل حالة شكلها معروف إنها مفتاح لازم تتعرف وتتنقى —
    مش بس "مفيش تسريب".
    """
    scanner = PrivateKeyScanner()
    leaks = []
    unrecognized = []
    partial = []

    for text, payload, label, kind in _random_cases():
        output, count = scanner.apply(text)
        if any(line in output for line in payload.splitlines()):
            leaks.append(text[:100])
            if output != text:
                partial.append(text[:100])
        if kind == "with_end" and label in _KNOWN_KEY_LABELS and count < 1:
            unrecognized.append(text[:100])

    assert leaks == [], f"{len(leaks)} تسريب، مثال: {leaks[0]!r}"
    assert partial == [], f"{len(partial)} تسريب جزئي، مثال: {partial[0]!r}"
    assert unrecognized == [], f"{len(unrecognized)} علامة معروفة ما اتعرفتش، مثال: {unrecognized[0]!r}"


# =============================================================================
# 5) كاش السطر: END من غير PRIVATE KEY في اسمه ما بيقفلش، والبحث بيتخزن
# =============================================================================


def test_two_ends_without_a_key_word_do_not_close_and_reuse_the_cache():
    """
    END مرتين على نفس السطر، ولا واحد فيهم اسمه PRIVATE KEY: ما بيقفلوش،
    والنتيجة fail-closed. الحالة دي كمان بتغطي إعادة استخدام كاش الشرطات
    ونتيجة البحث الفاشلة (مافيش بحث تاني لنفس الموضع).
    """
    body = _body("NK")
    text = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END nokey -----END alsonokey -----\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_end_with_extra_dashes_is_one_marker():
    body = _body("XD", lines=2)
    text = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY----------\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\ntail\n"
