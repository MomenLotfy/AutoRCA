"""
tests/test_redaction_pem_whitespace.py
-----------------------------------------------------------------------------
إغلاق تجاوز الـTAB في ماسح المفاتيح:

كان _MARKER_RE و_BEGIN_START_RE بيقبلوا مسافة عادية بس بعد BEGIN/END، فأي
علامة فيها TAB بعد الكلمة كانت بتتعامل كنص عادي والمفتاح كله يفضل ظاهر.
كذلك المسافة بين PRIVATE وKEY جوه اسم العلامة كانت لازم تكون مسافة واحدة.

الاختبارات هنا بتغطي:
1) BEGIN + TAB، END + TAB.
2) مسافات متعددة بعد العلامة.
3) TAB جوه اسم العلامة (PRIVATE<TAB>KEY) ومسافات متعددة.
4) علامة مبتورة فيها TAB.
5) حروف مختلطة + TAB.
6) TAB قبل العلامة وبعدها، وCRLF، وform feed، ومسافات زائدة كتير.
7) عدم ظهور أي جزء من جسم المفتاح في الناتج في كل الحالات.
8) النصوص العادية والشهادات والمفاتيح العامة زي ما هي.
9) تأكيد عدم وجود regression في PGP وnested وtruncated markers.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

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
# 1) و 2) TAB بعد BEGIN وEND
# =============================================================================


def test_tab_after_begin_is_redacted():
    body = _body("TB")
    text = f"head\n-----BEGIN\tPRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}\ntail\n"


def test_tab_after_end_is_redacted():
    body = _body("TE")
    text = f"head\n-----BEGIN PRIVATE KEY-----\n{body}\n-----END\tPRIVATE KEY-----\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}\ntail\n"


def test_tab_on_both_markers():
    body = _body("TD")
    text = f"-----BEGIN\tPRIVATE KEY-----\n{body}\n-----END\tPRIVATE KEY-----\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\n"


def test_the_early_return_does_not_skip_a_tab_marker():
    """لو الفحص السريع ما قبلش الـTAB كان بيرجّع النص زي ما هو من غير مسح."""
    body = _body("TR", lines=2)
    text = f"-----BEGIN\tRSA PRIVATE KEY-----\n{body}\n"

    output, count = PrivateKeyScanner().apply(text)

    assert count == 1
    _assert_no_leak({"body": body}, output)
    assert output == PRIVATE_KEY_TOKEN


# =============================================================================
# 3) مسافات متعددة بعد العلامة
# =============================================================================


@pytest.mark.parametrize("gap", ["   ", "     ", "\t ", " \t\t ", "          "])
def test_multiple_spaces_after_markers(gap):
    body = _body("MS")
    text = (
        f"head\n-----BEGIN{gap}PRIVATE KEY-----\n{body}\n"
        f"-----END{gap}PRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}\ntail\n"


# =============================================================================
# 4) TAB جوه اسم العلامة
# =============================================================================


@pytest.mark.parametrize(
    "label",
    [
        "PRIVATE\tKEY",
        "PRIVATE  KEY",
        "PRIVATE\t\tKEY",
        "private\tkey",
        "Private \t Key",
        "RSA\tPRIVATE\tKEY",
        "OPENSSH\tPRIVATE  KEY",
    ],
)
def test_whitespace_inside_the_label(label):
    body = _body("IL")
    text = f"pre\n-----BEGIN {label}-----\n{body}\n-----END {label}-----\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


# =============================================================================
# 5) علامة مبتورة فيها TAB
# =============================================================================


@pytest.mark.parametrize(
    "marker",
    [
        "-----BEGIN\tPRIVATE KEY---",
        "-----BEGIN\tPRIVATE\tKEY---",
        "-----BEGIN\tPRIVATE KEY----",
        "-----BEGIN\tPRIV",
        "-----BEGIN\t",
        "-----BEGIN\t",
    ],
)
def test_truncated_marker_with_tab(marker):
    body = _body("TT")
    text = f"head\n{marker}\n{body}\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text.startswith("head\n")
    assert report.text.count(PRIVATE_KEY_TOKEN) == 1


# =============================================================================
# 6) حروف مختلطة + TAB
# =============================================================================


@pytest.mark.parametrize(
    ("begin", "end"),
    [
        ("-----begin\tprivate key-----", "-----end\tprivate key-----"),
        ("-----Begin\tPrivate Key-----", "-----End\tPrivate Key-----"),
        ("-----bEgIn\tPrIvAtE kEy-----", "-----eNd\tPrIvAtE kEy-----"),
    ],
)
def test_mixed_case_markers_with_tab(begin, end):
    body = _body("MC")
    text = f"pre\n{begin}\n{body}\n{end}\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


# =============================================================================
# 7) TAB قبل العلامة وبعدها، CRLF، form feed، مسافات زائدة
# =============================================================================


def test_tabs_before_and_after_the_markers():
    body = _body("TX")
    text = f"\t\t{_line('TP')}\t-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\t\t\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"\t\t{_line('TP')}\t{PRIVATE_KEY_TOKEN}\n"


def test_crlf_lines_with_tabs():
    body = _body("CL").replace("\n", "\r\n")
    text = f"head\r\n-----BEGIN\tPRIVATE KEY-----\r\n{body}\r\n-----END\tPRIVATE KEY-----\r\ntail\r\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    # الـ\r بتاع CRLF بيبقى جوه المنطقة المتنقية، فالـ\n اللي بعده بيفضل.
    assert report.text == f"head\r\n{PRIVATE_KEY_TOKEN}\ntail\r\n"


@pytest.mark.parametrize("ws", ["\f", "\v", " \f ", "\t\v"])
def test_form_feed_and_vertical_tab_after_markers(ws):
    body = _body("FF")
    text = f"-----BEGIN{ws}PRIVATE KEY-----\n{body}\n-----END{ws}PRIVATE KEY-----\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\n"


@pytest.mark.parametrize("trailing", [1, 8, 30, 64])
def test_many_trailing_spaces_after_the_marker(trailing):
    body = _body("TS")
    text = (
        f"head\n-----BEGIN PRIVATE KEY-----\n{body}\n"
        f"-----END PRIVATE KEY-----{' ' * trailing}\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}\ntail\n"


# =============================================================================
# 8) النصوص العادية والشهادات والمفاتيح العامة: زي ما هي
# =============================================================================

UNTOUCHED = (
    "the log says BEGIN\tand END but has no markers",
    "prefix -----BEGIN\twithout the rest of the marker",
    "-----BEGIN\tPUBLIC KEY-----\nMIIBpubbody\n-----END\tPUBLIC KEY-----\n",
    "-----BEGIN CERTIFICATE-----\nMIIBcertbody\n-----END CERTIFICATE-----\n",
    "-----BEGIN\tCERTIFICATE-----\nMIIBcertbody\n-----END\tCERTIFICATE-----\n",
    "-----BEGIN EC PARAMETERS-----\nBggqbody\n-----END EC PARAMETERS-----\n",
    "-----BEGIN NOT A KEY-----\tcontent -----END NOT A KEY-----\n",
    "docs mention PRIVATE KEY----- without a BEGIN",
)


@pytest.mark.parametrize("text", UNTOUCHED)
def test_policy_unchanged_for_ordinary_text_and_non_key_markers(text):
    assert redact_text(text) == text


def test_documented_false_positive_key_word_in_prose_with_tab():
    """False positive متعمّد: كلمة KEY بعد علامة مبتورة بTAB بتتنقّى كمان."""
    text = "use -----BEGIN\tYOUR KEY HERE in the docs"
    output = redact_text(text)

    assert output != text
    assert "YOUR KEY HERE" not in output
    assert PRIVATE_KEY_TOKEN in output


# =============================================================================
# 9) مفيش regression في PGP وnested وtruncated
# =============================================================================


def test_pgp_block_still_redacted_with_tabs():
    body = _body("PG")
    text = (
        f"head\n-----BEGIN\tPGP PRIVATE KEY BLOCK-----\n{body}\n"
        f"-----END\tPGP PRIVATE KEY BLOCK-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"head\n{PRIVATE_KEY_TOKEN}\ntail\n"


def test_nested_markers_with_tabs():
    outer_a, inner, outer_b = _body("NA"), _body("NB"), _body("NC")
    text = (
        f"-----BEGIN\tPRIVATE KEY-----\n{outer_a}\n"
        f"-----BEGIN\tEC PRIVATE KEY-----\n{inner}\n-----END\tEC PRIVATE KEY-----\n"
        f"{outer_b}\n-----END\tPRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer_a": outer_a, "inner": inner, "outer_b": outer_b}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\ntail\n"


def test_truncated_end_with_tab_still_does_not_prove_closure():
    body = _body("TZ")
    text = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END\tPRIVATE KEY---\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_every_whitespace_variant_of_a_full_key_is_redacted():
    """جدول شامل: كل شكل علامة معروف لازم يتنقّى، والباقي يفضل زي ما هو."""
    body = _body("WV", lines=3)
    variants = [
        ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
        ("-----BEGIN\tPRIVATE KEY-----", "-----END\tPRIVATE KEY-----"),
        ("-----BEGIN   PRIVATE KEY-----", "-----END   PRIVATE KEY-----"),
        ("-----BEGIN\tPRIVATE\tKEY-----", "-----END\tPRIVATE\tKEY-----"),
        ("-----begin\tprivate\tkey-----", "-----end\tprivate\tkey-----"),
        ("-----BEGIN\vPRIVATE KEY-----", "-----END\vPRIVATE KEY-----"),
    ]
    for begin, end in variants:
        text = f"{begin}\n{body}\n{end}\ntail\n"
        report = Redactor().redact(text)
        _assert_no_leak({"body": body}, report.text)
        assert report.text == f"{PRIVATE_KEY_TOKEN}\ntail\n", begin
