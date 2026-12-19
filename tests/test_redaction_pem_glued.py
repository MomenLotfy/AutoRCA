"""
tests/test_redaction_pem_glued.py
-----------------------------------------------------------------------------
الحد الأخير: علامات PEM الملزوقة (من غير whitespace بعد BEGIN/END).

"-----BEGINPRIVATE KEY-----" ما كانتش بتتعرف خالص، فجسم المفتاح كان يفضل
ظاهر. المطلوب: قبول الأسماء المعروفة الملزوقة بس، ورفض أي كلام تاني ملزوق
(زي "-----BEGINNING") عشان ما نغلطش في النص العادي.

الأسماء المقبولة ملزوقة: PRIVATE KEY, RSA PRIVATE KEY, EC PRIVATE KEY,
DSA PRIVATE KEY, OPENSSH PRIVATE KEY, ENCRYPTED PRIVATE KEY,
PGP PRIVATE KEY BLOCK — بأي حالة حروف، ومع بادئة مقطوعة منها.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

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
# الحالات الموجبة: أسماء معروفة ملزوقة
# =============================================================================

GLUED_LABELS = (
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
)


@pytest.mark.parametrize("label", GLUED_LABELS)
def test_glued_begin_and_end(label):
    body = _body("GL")
    text = f"pre\n-----BEGIN{label}-----\n{body}\n-----END{label}-----\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}\npost\n"


@pytest.mark.parametrize("label", GLUED_LABELS)
def test_glued_begin_only_is_fail_closed(label):
    body = _body("GO", lines=3)
    text = f"pre\n-----BEGIN{label}-----\n{body}\npost\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"pre\n{PRIVATE_KEY_TOKEN}"


@pytest.mark.parametrize("label", GLUED_LABELS)
def test_glued_mixed_case(label):
    body = _body("GC", lines=3)
    text = f"-----begin{label.lower()}-----\n{body}\n-----end{label.lower()}-----\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\n"


@pytest.mark.parametrize(
    "label",
    ["PRIV", "PRIVATE", "RSA PRIV", "OPENSSH PRIVATE", "ENCRYPTED", "PGP PRIVATE"],
)
def test_glued_truncated_label_is_fail_closed(label):
    body = _body("GT", lines=3)
    text = f"head\n-----BEGIN{label}\n{body}\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text.startswith("head\n")
    assert report.text.count(PRIVATE_KEY_TOKEN) == 1


def test_glued_label_with_long_algorithm_name():
    body = _body("GA", lines=3)
    text = f"-----BEGINPRIVATE KEY {'N' * 5000}-----\n{body}\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_glued_label_with_tab_inside():
    body = _body("GI", lines=3)
    text = f"-----BEGINPRIVATE\tKEY-----\n{body}\n-----ENDPRIVATE\tKEY-----\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\n"


# =============================================================================
# نفس السطر: مخلوط ملزوق وعادي، ومتداخل، وEND مشوّه
# =============================================================================


def test_glued_and_standard_blocks_on_the_same_line():
    first, second, third = _line("M1"), _line("M2"), _line("M3")
    text = (
        f"-----BEGINPRIVATE KEY----- {first} -----ENDPRIVATE KEY----- "
        f"-----BEGIN PRIVATE KEY----- {second} -----END PRIVATE KEY----- "
        f"-----BEGINRSA PRIVATE KEY----- {third} -----ENDRSA PRIVATE KEY-----"
    )

    output, count = PrivateKeyScanner().apply(text)

    assert count == 3
    assert output == " ".join([PRIVATE_KEY_TOKEN] * 3)
    for body in (first, second, third):
        assert body not in output


def test_nested_glued_blocks():
    outer, inner = _body("N1"), _body("N2")
    text = (
        f"-----BEGINPRIVATE KEY-----\n{outer}\n"
        f"-----BEGINEC PRIVATE KEY-----\n{inner}\n-----ENDEC PRIVATE KEY-----\n"
        f"{outer}\n-----ENDPRIVATE KEY-----\ntail\n"
    )

    report = Redactor().redact(text)

    _assert_no_leak({"outer": outer, "inner": inner}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\ntail\n"


def test_glued_end_without_dashes_does_not_close():
    body = _body("N3", lines=3)
    text = f"-----BEGINPRIVATE KEY-----\n{body}\n-----ENDPRIVATE KEY---\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == PRIVATE_KEY_TOKEN


def test_glued_end_with_extra_dashes():
    body = _body("N4", lines=2)
    text = f"-----BEGINPRIVATE KEY-----\n{body}\n-----ENDPRIVATE KEY---------\ntail\n"

    report = Redactor().redact(text)

    _assert_no_leak({"body": body}, report.text)
    assert report.text == f"{PRIVATE_KEY_TOKEN}\ntail\n"


# =============================================================================
# الحالات السالبة: كلام عادي ملزوق
# =============================================================================

PROSE_AND_UNKNOWN = (
    "-----BEGINNING of the log",
    "-----BEGINNER guide",
    "-----BEGINNINGS are hard",
    "-----BEGINPRIVATEX KEY-----",
    "-----BEGINEC2 instance started",
    "-----BEGIN something else entirely here",
    "the log says BEGIN and END but has no markers",
    "-----BEGINNOTAKEY-----",
)


@pytest.mark.parametrize("text", PROSE_AND_UNKNOWN)
def test_unknown_glued_labels_stay_prose(text):
    assert redact_text(text) == text


def test_unknown_glued_label_does_not_hide_a_body_it_should_not_hide():
    """نص عادي بعد BEGIN ملزوق مجهول: ما بيتحولش لمفتاح، والنتيجة زي ما هي."""
    text = "-----BEGINNING of the log\nSECRETBODY\n"
    assert redact_text(text) == text


# =============================================================================
# CERTIFICATE / PUBLIC KEY / EC PARAMETERS: زي ما هي
# =============================================================================


@pytest.mark.parametrize(
    "label",
    ["CERTIFICATE", "PUBLIC KEY", "EC PARAMETERS", "RSA PUBLIC KEY", "NOT A KEY"],
)
def test_non_key_markers_stay_unchanged_standard_and_glued(label):
    standard = f"-----BEGIN {label}-----\nMIIBbodyline\n-----END {label}-----\n"
    glued = f"-----BEGIN{label}-----\nMIIBbodyline\n-----END{label}-----\n"

    assert redact_text(standard) == standard
    assert redact_text(glued) == glued


# =============================================================================
# لا تسريب من أي جسم في كل الأشكال الملزوقة
# =============================================================================


def test_no_body_fragment_survives_across_glued_shapes():
    bodies = {f"g{index}": _body(f"GB{index}", lines=3) for index in range(len(GLUED_LABELS))}
    text = ""
    for (name, body), label in zip(bodies.items(), GLUED_LABELS):
        text += f"-----BEGIN{label}-----\n{body}\n-----END{label}-----\n"

    report = Redactor().redact(text)

    _assert_no_leak(bodies, report.text)
    assert report.text.count(PRIVATE_KEY_TOKEN) == len(GLUED_LABELS)


def test_glued_marker_with_no_label_at_all_is_not_recognized():
    """
    "-----BEGIN-----": مفيش اسم خالص بعد الكلمة، واللي بعدها شرطات مش حروف.
    ده مش اسم معروف ملزوق، فبيفضل نص عادي زي أي حاجة مش علامة.
    """
    for text in ("-----BEGIN-----", "-----BEGIN-----\nSECRETBODY\n", "-----END-----"):
        assert redact_text(text) == text
