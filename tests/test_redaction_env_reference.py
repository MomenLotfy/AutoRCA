"""
قاعدة الإسناد لازم تفرّق بين سر حقيقي ومرجع لمتغير بيئة.

السطر secret = os.environ["SECRET_KEY"] كود سليم، ولازم يفضل زي ما هو.
"""

from __future__ import annotations

import ast

import pytest

from redaction import redact_text

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def assert_valid_python(source: str) -> None:
    ast.parse(source)


@pytest.mark.parametrize(
    "source",
    [
        'secret = os.environ["SECRET_KEY"]',
        "secret = os.getenv('SECRET_KEY')",
        'api_key = os.environ.get("API_KEY")',
        'token = os.environ.setdefault("TOKEN", "x")',
        "password = process.env.DB_PASSWORD",
        'secret = env["SECRET"]',
        'secret = environ.get("SECRET")',
        'secret = System.getenv("SECRET")',
        'db_password = os.environ["DB_PASSWORD"]',
    ],
)
def test_environment_reference_is_not_corrupted(source):
    assert redact_text(source) == source
    assert_valid_python(source)


@pytest.mark.parametrize(
    "source",
    [
        "password = import.meta.env.DB_PASSWORD",
        "apiKey = process.env.API_KEY",
    ],
)
def test_javascript_environment_reference_is_not_corrupted(source):
    # مراجع جافاسكريبت مش بايثون، فبنقارن النص بس من غير ast.parse.
    assert redact_text(source) == source


def test_multiline_environment_reference_is_not_corrupted():
    source = 'secret = os.environ[\n    "SECRET_KEY"\n]\n'
    assert redact_text(source) == source
    assert_valid_python(source)


def test_environment_reference_inside_a_function_is_not_corrupted():
    source = 'def build():\n    secret = os.environ["SECRET_KEY"]\n    return secret\n'
    assert redact_text(source) == source
    assert_valid_python(source)


def test_literal_secret_value_is_still_redacted():
    redacted = redact_text(f'api_key = "{AWS_KEY}"')
    assert AWS_KEY not in redacted
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in redacted


def test_literal_password_value_is_still_redacted():
    redacted = redact_text('password = "hunter2hunter2"')
    assert "hunter2hunter2" not in redacted
    assert "[REDACTED:SECRET]" in redacted


def test_unquoted_literal_value_is_still_redacted():
    redacted = redact_text("db_password=hunter2hunter2")
    assert "hunter2hunter2" not in redacted
    assert "[REDACTED:SECRET]" in redacted


def test_unknown_bracket_expression_stays_fail_closed():
    # mydict[ مش مرجع بيئة معروف، فالقاعدة بتفضل fail-closed زي قبل كده.
    redacted = redact_text('secret = mydict["SECRET_KEY"]')
    assert "[REDACTED:SECRET]" in redacted


def test_reference_with_default_literal_keeps_the_literal_call():
    source = 'token = os.environ.get("TOKEN", "fallback")'
    assert redact_text(source) == source
    assert_valid_python(source)


def test_redacted_output_is_still_valid_python():
    source = 'password = "hunter2hunter2"\nother = 1\n'
    redacted = redact_text(source)
    assert "hunter2hunter2" not in redacted
    assert_valid_python(redacted)
