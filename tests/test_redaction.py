"""
tests/test_redaction.py
-----------------------------------------------------------------------------
اختبارات وحدة لطبقة التنقية المركزية (redaction/).

كل القيم هنا مزيفة ومكتوبة خصيصًا للاختبار (نفس الأشكال الشائعة في وثائق
المزودين) — مفيش أي سر حقيقي في الملف.

الاختبارات تغطي: كل نوع سر مطلوب، الأسطر المتعددة، الـ JSON والـ YAML،
بيانات الدخول في الـ URL، المفاتيح الخاصة متعددة الأسطر، أكثر من سر في نفس
النص، نص بدون أسرار، الحالات اللي شبه سر (false positives)، الـ idempotency،
المدخلات الغريبة، وعدم تسريب القيم في تقرير التنقية.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import json
import time

import pytest

from redaction import (
    DEFAULT_RULES,
    RedactionRule,
    Redactor,
    looks_like_secret,
    redact_structure,
    redact_text,
)

# ---------------------------------------------------------------------------
# قيم مزيفة بأشكال حقيقية (مش أسرار فعلية)
# ---------------------------------------------------------------------------
AWS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
GITHUB_TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
GITHUB_PAT = "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"
OPENAI_KEY = "sk-abcdefghijklmnopqrstuvwxyz0123456789"
STRIPE_KEY = "sk_live_51HabcdEFGHijklMNOP1234"
SLACK_TOKEN = "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
GOOGLE_KEY = "AIzaSyA1234567890abcdefghijklmnopqrstu"
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)
PASSWORD = "hunter2hunter2"
DB_URL = f"postgres://appuser:{PASSWORD}@db.internal:5432/app"
BEARER = "Bearer abcdef1234567890xyzABC"
PEM_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz\n"
    "abcdefghijklmnopqrstuvwxyz0987654321\n"
    "-----END RSA PRIVATE KEY-----"
)


# =============================================================================
# 1) كل نوع سر لازم يتنقى
# =============================================================================


@pytest.mark.parametrize(
    "name, secret, text, token",
    [
        ("aws_access_key_id", AWS_KEY_ID, f"creds {AWS_KEY_ID} loaded", "[REDACTED:AWS_ACCESS_KEY_ID]"),
        (
            "aws_secret_access_key",
            AWS_SECRET,
            f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}",
            "[REDACTED:AWS_SECRET_ACCESS_KEY]",
        ),
        ("github_token", GITHUB_TOKEN, f"remote https://{GITHUB_TOKEN}@github.com/o/r", "[REDACTED:GITHUB_TOKEN]"),
        ("github_pat", GITHUB_PAT, f"token {GITHUB_PAT} used", "[REDACTED:GITHUB_TOKEN]"),
        ("openai", OPENAI_KEY, f"OPENAI_API_KEY={OPENAI_KEY}", "[REDACTED:API_KEY]"),
        ("stripe", STRIPE_KEY, f"key {STRIPE_KEY} set", "[REDACTED:API_KEY]"),
        ("slack", SLACK_TOKEN, f"slack {SLACK_TOKEN} posted", "[REDACTED:API_KEY]"),
        ("google", GOOGLE_KEY, f"maps key {GOOGLE_KEY}", "[REDACTED:API_KEY]"),
        ("jwt", JWT_TOKEN, f"authorization payload {JWT_TOKEN}", "[REDACTED:JWT]"),
        ("bearer", BEARER, f"Authorization: {BEARER}", "[REDACTED:TOKEN]"),
        ("basic", "Basic dXNlcjpwYXNzd29yZA==", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "[REDACTED:TOKEN]"),
        ("url_credentials", PASSWORD, DB_URL, "[REDACTED:PASSWORD]"),
        ("private_key", PEM_KEY, f"key file:\n{PEM_KEY}\nend", "[REDACTED:PRIVATE_KEY]"),
        ("env_assignment", "s3cr3tValue99", "SECRET_KEY=s3cr3tValue99", "[REDACTED:SECRET]"),
        ("json_secret", "jsonValue12345", '{"password": "jsonValue12345"}', "[REDACTED:SECRET]"),
        ("yaml_secret", "yamlValue12345", "database:\n  password: yamlValue12345\n", "[REDACTED:SECRET]"),
        ("dotenv_token", "tok_9f8e7d6c5b4a", "API_TOKEN=tok_9f8e7d6c5b4a", "[REDACTED:SECRET]"),
    ],
)
def test_each_secret_type_is_redacted(name, secret, text, token):
    report = Redactor().redact(text)

    assert secret not in report.text, f"{name}: القيمة الأصلية لسه ظاهرة"
    assert token in report.text, f"{name}: العنصر البديل مش موجود"
    assert report.total >= 1
    assert report.changed is True


# =============================================================================
# 2) أسطر متعددة: لوج، traceback، وgit diff
# =============================================================================


def test_secrets_in_a_multiline_traceback_are_redacted():
    traceback_text = (
        "Traceback (most recent call last):\n"
        '  File "app.py", line 12, in <module>\n'
        "    client = ApiClient(token=\"%s\")\n"
        "KeyError: 'PORT'\n"
        "auth header was Authorization: %s\n" % (GITHUB_TOKEN, BEARER)
    )

    redacted = redact_text(traceback_text)

    assert GITHUB_TOKEN not in redacted
    assert "abcdef1234567890xyzABC" not in redacted
    assert "Traceback (most recent call last):" in redacted
    assert "KeyError: 'PORT'" in redacted
    assert 'File "app.py", line 12' in redacted


def test_secrets_in_a_git_diff_are_redacted_and_the_diff_stays_readable():
    diff_text = (
        "diff --git a/.env b/.env\n"
        "--- a/.env\n"
        "+++ b/.env\n"
        "@@ -1,3 +1,3 @@\n"
        "-PORT=8000\n"
        "-AWS_SECRET_ACCESS_KEY=%s\n"
        "+SECRET_KEY=%s\n"
        "+DEBUG=true\n" % (AWS_SECRET, PASSWORD)
    )

    redacted = redact_text(diff_text)

    assert AWS_SECRET not in redacted
    assert PASSWORD not in redacted
    # سياق الـ diff كامل: الملف، الهانك، والسطور المحذوفة/المضافة.
    assert "diff --git a/.env b/.env" in redacted
    assert "@@ -1,3 +1,3 @@" in redacted
    assert "-PORT=8000" in redacted
    assert "+DEBUG=true" in redacted
    assert "AWS_SECRET_ACCESS_KEY=" in redacted
    assert "SECRET_KEY=" in redacted


def test_secrets_in_a_ci_log_are_redacted():
    ci_log = (
        "[build] step 3/7: docker login\n"
        "docker login -u bot --password=%s\n"
        "[build] using token %s\n"
        "[build] done\n" % (PASSWORD, GITHUB_TOKEN)
    )

    redacted = redact_text(ci_log)

    assert PASSWORD not in redacted
    assert GITHUB_TOKEN not in redacted
    assert "[build] step 3/7: docker login" in redacted
    assert "[build] done" in redacted


# =============================================================================
# 3) JSON وYAML وURLs
# =============================================================================


def test_json_document_with_several_secrets():
    payload = {
        "aws_access_key_id": AWS_KEY_ID,
        "api_key": OPENAI_KEY,
        "database": {"url": DB_URL},
        "region": "eu-west-1",
        "retries": 3,
    }

    redacted = redact_text(json.dumps(payload, indent=2))

    for secret in (AWS_KEY_ID, OPENAI_KEY, PASSWORD):
        assert secret not in redacted
    assert "eu-west-1" in redacted
    assert '"retries": 3' in redacted
    # النص لسه JSON صالح للقراءة الآدمية (مش اتكسر).
    assert redacted.count("{") == redacted.count("}")


def test_yaml_document_keeps_non_secret_values():
    yaml_text = (
        "service: api\n"
        "database:\n"
        "  host: db.internal\n"
        f"  password: {PASSWORD}\n"
        "  port: 5432\n"
        f"token: {JWT_TOKEN}\n"
    )

    redacted = redact_text(yaml_text)

    assert PASSWORD not in redacted
    assert JWT_TOKEN not in redacted
    assert "host: db.internal" in redacted
    assert "port: 5432" in redacted


def test_url_credentials_keep_the_scheme_and_username():
    redacted = redact_text(f"connecting to {DB_URL} now")

    assert PASSWORD not in redacted
    assert "postgres://appuser:[REDACTED:PASSWORD]@db.internal:5432/app" in redacted


# =============================================================================
# 4) أكثر من سر، ونص بدون أسرار
# =============================================================================


def test_multiple_secrets_in_one_text_are_all_redacted():
    text = (
        f"AWS={AWS_KEY_ID}\n"
        f"gh={GITHUB_TOKEN}\n"
        f"db={DB_URL}\n"
        f"header=Authorization: {BEARER}\n"
        "normal line stays\n"
    )

    report = Redactor().redact(text)

    for secret in (AWS_KEY_ID, GITHUB_TOKEN, PASSWORD):
        assert secret not in report.text
    assert "normal line stays" in report.text
    assert report.total >= 4
    assert set(report.counts) >= {
        "aws_access_key_id",
        "github_token",
        "url_credentials",
        "authorization_header",
    }


def test_text_without_secrets_is_unchanged():
    text = (
        "diff --git a/app.py b/app.py\n"
        "@@ -1 +1 @@\n"
        "-    port = 8080\n"
        "+    port = 9090\n"
        "KeyError: 'PORT'\n"
        "commit 0f1e2d3c4b5a69788796a5b4c3d2e1f009182736\n"
    )

    report = Redactor().redact(text)

    assert report.text == text
    assert report.total == 0
    assert report.changed is False


# =============================================================================
# 5) false positives
# =============================================================================


@pytest.mark.parametrize(
    "text",
    [
        "max_tokens: 4096",
        "token: expired",
        "password: null",
        "SECRET_KEY=",
        "token_type: bearer",
        "Authorization is required for this endpoint",
        "a basic understanding of git",
        "SELECT * FROM users WHERE token_count > 5",
        "commit 0f1e2d3c4b5a69788796a5b4c3d2e1f009182736",
        "version: 1.2.3",
        "request id 123e4567-e89b-12d3-a456-426614174000",
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
        "port 8080 already in use",
        "aws region eu-west-1",
        "github.com/aboismail12-cyber/AutoRCA",
    ],
)
def test_innocuous_text_is_not_redacted(text):
    report = Redactor().redact(text)

    assert report.text == text
    assert report.total == 0


def test_looks_like_secret_rejects_short_and_placeholder_values():
    assert looks_like_secret("abc") is False
    assert looks_like_secret("") is False
    assert looks_like_secret("4096") is False
    assert looks_like_secret("[REDACTED:SECRET]") is False
    assert looks_like_secret("hunter2hunter2") is True


# =============================================================================
# 6) idempotency
# =============================================================================


@pytest.mark.parametrize(
    "text",
    [
        f"key {AWS_KEY_ID}",
        f"Authorization: {BEARER}",
        DB_URL,
        PEM_KEY,
        f"SECRET_KEY={PASSWORD}",
        '{"password": "jsonValue12345"}',
        f"gh {GITHUB_TOKEN} and jwt {JWT_TOKEN}",
    ],
)
def test_redaction_is_idempotent(text):
    once = redact_text(text)
    twice = redact_text(once)

    assert twice == once
    assert Redactor().redact(once).total == 0


def test_redaction_is_deterministic():
    text = f"{AWS_KEY_ID} {GITHUB_TOKEN} {DB_URL}"

    first = Redactor().redact(text)
    second = Redactor().redact(text)

    assert first.text == second.text
    assert dict(first.counts) == dict(second.counts)


# =============================================================================
# 7) مدخلات غريبة أو تالفة
# =============================================================================


def test_none_becomes_an_empty_string():
    assert redact_text(None) == ""


def test_bytes_are_decoded_and_redacted():
    assert GITHUB_TOKEN not in redact_text(f"token {GITHUB_TOKEN}".encode("utf-8"))


def test_non_string_values_are_returned_untouched():
    for value in (123, 1.5, True, [], {}, object()):
        assert Redactor().redact(value).text is value


def test_structure_redaction_handles_nesting():
    payload = {
        "evidence": [{"raw_reference": f"SECRET_KEY={PASSWORD}", "count": 2}],
        "meta": ("token " + GITHUB_TOKEN, 7),
        "ok": None,
    }

    safe = redact_structure(payload)

    assert PASSWORD not in json.dumps(safe)
    assert GITHUB_TOKEN not in json.dumps(safe)
    assert safe["evidence"][0]["count"] == 2
    assert safe["evidence"][0]["raw_reference"] == "SECRET_KEY=[REDACTED:SECRET]"
    assert safe["meta"][1] == 7


def test_long_input_is_handled_quickly():
    # نص كبير فيه مرشحات كتير شبه السر — لازم ينتهي بسرعة (مفيش ReDoS).
    text = ("-----BEGIN RSA PRIVATE KEY-----" + "A" * 5000 + "\n") * 20
    text += ("token=abc " + "x" * 200 + "\n") * 200

    started = time.perf_counter()
    redacted = redact_text(text)
    elapsed = time.perf_counter() - started

    assert elapsed < 3.0, f"التنقية بطيئة بشكل غير مقبول: {elapsed:.2f}s"
    assert "[REDACTED:PRIVATE_KEY]" in redacted


# =============================================================================
# 8) التقرير ما بيحتويش أي قيمة أصلية، والتوسيع سهل
# =============================================================================


def test_report_never_contains_the_original_value():
    report = Redactor().redact(f"AWS={AWS_KEY_ID} db={DB_URL}")

    serialized = json.dumps({"text": report.text, "counts": dict(report.counts)})
    assert AWS_KEY_ID not in serialized
    assert PASSWORD not in serialized
    assert set(report.counts) == {"aws_access_key_id", "url_credentials"}


def test_new_patterns_can_be_added_without_touching_the_engine():
    custom = RedactionRule(
        name="internal_id",
        token="[REDACTED:INTERNAL_ID]",
        pattern=__import__("re").compile(r"\bINT-[0-9]{6}\b"),
    )
    redactor = Redactor(rules=DEFAULT_RULES + (custom,))

    report = redactor.redact("ticket INT-123456 and key " + GITHUB_TOKEN)

    assert "INT-123456" not in report.text
    assert GITHUB_TOKEN not in report.text
    assert report.counts["internal_id"] == 1
    assert report.counts["github_token"] == 1


# =============================================================================
# 9) تفاصيل الفلتر والفحوص التحفظية (تغطية الحدود)
# =============================================================================


def test_opaque_credential_checks_reject_english_words_and_placeholders():
    from redaction.patterns import looks_like_base64_credential, looks_like_opaque_credential

    assert looks_like_opaque_credential("short") is False
    assert looks_like_opaque_credential("authentication") is False
    assert looks_like_opaque_credential("[REDACTED:TOKEN]") is False
    assert looks_like_opaque_credential("abcdef1234567890") is True
    assert looks_like_opaque_credential("token_with_underscores") is True

    assert looks_like_base64_credential("short") is False
    assert looks_like_base64_credential("[REDACTED:TOKEN]") is False
    assert looks_like_base64_credential("dXNlcjpwYXNz") is False  # حروف بس، مفيش رقم أو = أو +
    assert looks_like_base64_credential("dXNlcjpwYXNzd29yZA==") is True


def test_redactor_exposes_its_rules():
    redactor = Redactor()
    assert redactor.rules == DEFAULT_RULES
    assert Redactor(rules=()).rules == ()


def test_log_filter_handles_dict_args_and_broken_format_strings():
    import logging

    from redaction import RedactionLogFilter

    records = []

    class _Capture(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    logger = logging.getLogger("autorca.redaction.dictargs")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = _Capture()
    logger.addHandler(handler)
    logger.addFilter(RedactionLogFilter())

    try:
        # BEARER في هذا الملف بيشمل كلمة Bearer، فبناخد القيمة لوحدها هنا.
        logger.info("%(header)s", {"header": f"Authorization: {BEARER}"})
        logger.info("plain %s %s", "one")  # عدد وسائط غلط: مفيش انفجار
        logger.info("number %d", 7)
    finally:
        logger.removeHandler(handler)
        logger.filters.clear()

    assert len(records) == 3
    assert "abcdef1234567890xyzABC" not in records[0]
    assert "[REDACTED:TOKEN]" in records[0]
    # صيغة وسائط غلط: الرسالة بتطلع كنصها بدون كسر ولا تسريب.
    assert records[1] == "plain %s %s"
    assert records[2] == "number 7"


def test_install_log_filter_is_idempotent():
    import logging

    from redaction import RedactionLogFilter, install_log_filter

    logger = logging.getLogger("autorca.redaction.install")
    try:
        first = install_log_filter(logger)
        second = install_log_filter(logger)
        assert first is second
        assert isinstance(first, RedactionLogFilter)
        assert sum(isinstance(f, RedactionLogFilter) for f in logger.filters) == 1
    finally:
        logger.filters.clear()
