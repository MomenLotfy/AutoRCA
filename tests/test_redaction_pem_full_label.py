"""
tests/test_redaction_pem_full_label.py
-----------------------------------------------------------------------------
إغلاق آخر حالتين في الماسح:

1) سياسة العلامات المبتورة: أي BEGIN مبتور = مفتاح مفتوح (fail-closed) حتى
   لو الـlabel مجهول أو lowercase أو فيه مسافات/TAB أو مش موجود. الاستثناء
   الوحيد: علامة كاملة لنوع معروف إنه مش مفتاح خاص (CERTIFICATE / PUBLIC KEY
   / EC PARAMETERS)، والنص العادي اللي شكله كلام (تعريفه في _looks_like_prose).

2) حد الـ64 حرف: PRIVATE KEY كان بيتدور عليه في آخر 64 حرف قبل الشرطات بس،
   فأي اسم فيه PRIVATE KEY أبعد من كده كان بيتسرب. دلوقتي البحث في الاسم
   كله، ومرة واحدة لكل سطر (خطي)، مع دعم TAB/مسافات متعددة بين الكلمتين.

كل جسم مفتاح هنا مولَّد في الاختبار، والتحقق على ظهور أي سطر منه في المخرجات.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import time

import pytest

from redaction import Redactor, redact_text
from redaction.private_keys import PRIVATE_KEY_TOKEN, PrivateKeyScanner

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
# 1) 2) 3) 4) علامات مبتورة: label مجهول، كابيتال، مسافات/TAB، بدون اسم
# =============================================================================

UNKNOWN_TRUNCATED = (
    "-----BEGIN newfangled key---",        # مجهول lowercase + شرطات مقطوعة
    "-----BEGIN unknown-format---",        # مجهول + شرطات مقطوعة
    "-----BEGIN custom private material",  # مجهول lowercase بدون شرطات
    "-----begin experimental key---",      # lowercase + شرطات مقطوعة
    "-----BEGIN PRIVATE KEY---",           # المثال الأصلي
    "-----BEGIN RSA PRIV",                 # كلمة مقطوعة
    "-----BEGIN zzz",                      # كلمة واحدة مجهولة
    "-----BEGIN foo bar",                  # كلمتين مجهولتين
    "-----BEGIN\tnewfangled\tkey---",      # TAB بين الكلمات
    "-----BEGIN   unknown   format   ",    # مسافات متعددة
    "-----BEGIN",                          # بدون أي label
    "-----BEGIN ",                         # مسافة وبس
    "-----BEGIN\t",                        # TAB وبس
    "-----BEGIN FOOBAR",                   # كابيتال مجهول
    "-----BEGIN secret",                   # كلمة مفردات
)


@pytest.mark.parametrize("marker", UNKNOWN_TRUNCATED)
def test_unknown_or_incomplete_markers_are_open_keys(marker):
    body = _body("UN")
    text = f"head line\n{marker}\n{body}\n[app] done\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head line\n{PRIVATE_KEY_TOKEN}"


def test_unknown_uppercase_truncated_marker():
    body = _body("UU")
    text = f"-----BEGIN NEWFANGLED KEY---\n{body}\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_unknown_marker_with_spaces_and_tab():
    body = _body("UT")
    text = f"-----BEGIN   custom\tprivate   material\n{body}\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_truncated_marker_without_a_label():
    for marker in ("-----BEGIN", "-----BEGIN ", "-----BEGIN\t", "-----BEGIN\v"):
        body = _body("NL", lines=2)
        report = Redactor().redact(f"{marker}\n{body}\n")
        _assert_no_leak({"body": body}, report.text)
        assert report.text == PRIVATE_KEY_TOKEN


def test_truncated_marker_with_body_on_the_same_line():
    body = _line("SL")
    text = f"-----BEGIN unknown-format--- {body}\nnext line\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


# =============================================================================
# 5) العلامات الكاملة اللي مش مفاتيح خاصة: زي ما هي
# =============================================================================


@pytest.mark.parametrize(
    "label",
    ["CERTIFICATE", "PUBLIC KEY", "EC PARAMETERS", "RSA PUBLIC KEY", "NOT A KEY"],
)
def test_complete_non_key_markers_remain_unchanged(label):
    text = f"pre\n-----BEGIN {label}-----\nMIIBbodyline\n-----END {label}-----\npost\n"
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "label",
    ["CERTIFICATE", "PUBLIC KEY", "EC PARAMETERS"],
)
def test_complete_non_key_markers_with_tabs_remain_unchanged(label):
    text = f"pre\n-----BEGIN\t{label}-----\nMIIBbodyline\n-----END\t{label}-----\npost\n"
    assert redact_text(text) == text


# =============================================================================
# 6) 7) 8) 9) PRIVATE KEY بعد 65 / 200 / 1000 / 10000 حرف
# =============================================================================


@pytest.mark.parametrize("gap", [0, 1, 65, 200, 1000, 10000])
def test_private_key_far_into_a_long_label(gap):
    filler = "N" * gap
    body = _body("LG")
    text = (
        f"pre\n-----BEGIN PRIVATE KEY {filler}-----\n{body}\n"
        f"-----END PRIVATE KEY {filler}-----\npost\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


@pytest.mark.parametrize("gap", [65, 200, 1000, 10000])
def test_private_key_with_tab_in_a_long_label(gap):
    filler = "N" * gap
    body = _body("LT", lines=3)
    text = f"-----BEGIN\tPRIVATE\tKEY\t{filler}-----\n{body}\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_private_key_after_10000_characters_single_line():
    body = _line("OL")
    text = "-----BEGIN PRIVATE KEY " + "N" * 10000 + "-----\n" + body + "\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


# =============================================================================
# 10) PGP PRIVATE KEY BLOCK
# =============================================================================


@pytest.mark.parametrize("gap", [" ", "\t", "   "])
def test_pgp_private_key_block(gap):
    body = _body("PG")
    text = (
        f"head\n-----BEGIN{gap}PGP PRIVATE KEY BLOCK-----\n{body}\n"
        f"-----END{gap}PGP PRIVATE KEY BLOCK-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}\ntail\n"


# =============================================================================
# 11) العلامات المتداخلة
# =============================================================================


def test_nested_markers_still_redacted():
    outer_a, inner, outer_b = _body("NA"), _body("NB"), _body("NC")
    text = (
        f"-----BEGIN PRIVATE KEY-----\n{outer_a}\n"
        f"-----BEGIN EC PRIVATE KEY-----\n{inner}\n-----END EC PRIVATE KEY-----\n"
        f"{outer_b}\n-----END PRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer_a": outer_a, "inner": inner, "outer_b": outer_b}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\ntail\n"


def test_nested_marker_with_an_unknown_inner_label():
    outer_a, inner = _body("ND"), _body("NE")
    text = (
        f"-----BEGIN PRIVATE KEY-----\n{outer_a}\n"
        f"-----BEGIN newfangled key---\n{inner}\n"
        f"-----END PRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    # الداخلي مبتور → مفتوح، فالعمق في الآخر 1 → fail-closed لآخر النص.
    _assert_no_leak({"outer": outer_a, "inner": inner}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


# =============================================================================
# 12) نفس السطر: علامات كتير بأسماء طويلة — لازم تفضل خطية
# =============================================================================


def _timed_apply(scanner: PrivateKeyScanner, text: str) -> float:
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        scanner.apply(text)
        best = min(best, time.perf_counter() - started)
    return best


def test_thousands_of_long_labels_on_one_line_stay_linear():
    scanner = PrivateKeyScanner()
    unit = "-----BEGIN PRIVATE KEY " + "N" * 1000 + "----- x "
    small = unit * 200
    large = unit * 1600  # 8x البيانات

    small_time = _timed_apply(scanner, small)
    large_time = _timed_apply(scanner, large)

    assert large_time < small_time * 20, f"{large_time / small_time:.1f}x لـ8x بيانات"
    assert large_time < 5.0, f"{large_time:.2f}s"


def test_thousands_of_truncated_markers_with_long_labels_on_one_line():
    scanner = PrivateKeyScanner()
    text = ("-----BEGIN newfangled key " + "N" * 1000 + " ") * 2000

    started = time.perf_counter()
    output, count = scanner.apply(text)
    elapsed = time.perf_counter() - started

    assert elapsed < 5.0, f"{elapsed:.2f}s"
    assert count == 1
    assert output == PRIVATE_KEY_TOKEN


def test_one_line_of_ten_thousand_character_labels_is_redacted():
    body = _line("TL")
    text = ("-----BEGIN PRIVATE KEY " + "N" * 10000 + "----- ") * 100 + body

    started = time.perf_counter()
    output, count = PrivateKeyScanner().apply(text)
    elapsed = time.perf_counter() - started

    assert elapsed < 5.0, f"{elapsed:.2f}s"
    _assert_no_leak({"body": body}, output)
    assert count == 1


# =============================================================================
# تعريف النص العادي: إيه اللي بيفضل prose وإيه اللي بيتنقّى
# =============================================================================

PROSE = (
    "log line -----BEGIN is how the header starts",
    "prefix -----BEGIN without the rest of the marker",
    "note -----BEGIN documentation for this flag",
    "the flag is -----BEGIN then a space",
    "note -----BEGIN x marks nothing here",
    "the line says -----BEGIN logline and stops",
    "-----BEGIN this line talks about many things in the log",
)


@pytest.mark.parametrize("text", PROSE)
def test_ordinary_prose_stays_untouched(text):
    assert redact_text(text) == text


DOCUMENTED_FALSE_POSITIVES = (
    "use -----BEGIN YOUR KEY HERE in the docs",          # كلمة KEY
    "note -----BEGIN the key rotation notes",            # كلمة key
    "-----BEGIN foo---",                                 # شرطات مقطوعة
    "-----BEGIN NEWFANGLED",                             # كابيتال مجهول
)


@pytest.mark.parametrize("text", DOCUMENTED_FALSE_POSITIVES)
def test_documented_false_positives_are_redacted(text):
    """False positives في الاتجاه الآمن: زيادة تنقية، مش تسريب."""
    output = redact_text(text)

    assert output != text
    assert PRIVATE_KEY_TOKEN in output


# =============================================================================
# 13) مفيش أي جزء من أي جسم مفتاح في المخرجات
# =============================================================================


def test_no_body_fragment_survives_across_all_shapes():
    bodies = {f"b{index}": _body(f"XB{index}", lines=4) for index in range(6)}
    markers = [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN\tPRIVATE\tKEY-----",
        "-----BEGIN newfangled key---",
        "-----BEGIN unknown-format---",
        "-----BEGIN " + "P" * 5000 + " PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ]
    text = ""
    for index, (name, body) in enumerate(bodies.items()):
        text += f"{markers[index]}\n{body}\n"
        if index % 2 == 0:
            text += "-----END PRIVATE KEY-----\n"

    report = Redactor().redact(text)

    _assert_no_leak(bodies, report.text)
    assert PRIVATE_KEY_TOKEN in report.text
