"""
اختبارات نطاق تنقية السجلات: لازم التنقية تغطي كل الـloggers والـhandlers،
مش الـroot logger بس.
"""

from __future__ import annotations

import logging

import pytest

from redaction import (
    default_redactor,
    install_log_redaction,
    uninstall_log_redaction,
)

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
BEARER = "Bearer abcdef1234567890xyzABC"
GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
PEM_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA1234567890abcdefghij\n"
    "-----END RSA PRIVATE KEY-----"
)
PASSWORD_LITERAL = "password=hunter2hunter2"


class Capture(logging.Handler):
    """handler بيسجّل النص المنسّق كامل (بما فيه الترايس باك)."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []
        self.setFormatter(logging.Formatter("%(name)s|%(levelname)s|%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


@pytest.fixture
def redaction_installed():
    """يثبت التنقية، ويرجّع كل حاجة زي ما كانت بعد الاختبار."""
    previous = install_log_redaction()
    try:
        yield
    finally:
        uninstall_log_redaction(previous)


@pytest.fixture
def clean_loggers():
    """يقفل الـhandlers والـpropagate لأي logger بيستخدمه الاختبار."""
    used: list[logging.Logger] = []

    def build(name: str, *, propagate: bool = True, level: int = logging.DEBUG):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.filters.clear()
        logger.setLevel(level)
        logger.propagate = propagate
        used.append(logger)
        return logger

    try:
        yield build
    finally:
        for logger in used:
            logger.handlers.clear()
            logger.filters.clear()
            logger.propagate = True
            logger.setLevel(logging.NOTSET)


def assert_no_secret(text: str, *secrets: str) -> None:
    for secret in secrets:
        assert secret not in text, f"السر ظهر زي ما هو في: {text!r}"


def test_root_logger_record_is_redacted(redaction_installed, clean_loggers):
    handler = Capture()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        logging.warning("aws key %s here", AWS_KEY)
    finally:
        root.removeHandler(handler)

    assert_no_secret(handler.text, AWS_KEY)
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in handler.text


def test_named_logger_record_is_redacted(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_named", propagate=False)
    logger.addHandler(handler)

    logger.warning("aws key %s here", AWS_KEY)

    assert_no_secret(handler.text, AWS_KEY)
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in handler.text


def test_nested_named_logger_record_is_redacted(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_nested.deep.child", propagate=False)
    logger.addHandler(handler)

    logger.error("token: %s", BEARER)

    assert_no_secret(handler.text, "abcdef1234567890xyzABC")
    assert "[REDACTED:TOKEN]" in handler.text


def test_directly_attached_handler_is_redacted(redaction_installed, clean_loggers):
    first = Capture()
    second = Capture()
    logger = clean_loggers("autorca.redaction.scope_direct", propagate=False)
    logger.addHandler(first)
    logger.addHandler(second)

    logger.warning("github %s", GITHUB_TOKEN)

    assert_no_secret(first.text, GITHUB_TOKEN)
    assert_no_secret(second.text, GITHUB_TOKEN)


def test_propagating_logger_is_redacted_through_root_handler(redaction_installed, clean_loggers):
    handler = Capture()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        logger = clean_loggers("autorca.redaction.scope_propagate", propagate=True)
        logger.warning("jwt %s", JWT)
    finally:
        root.removeHandler(handler)

    assert_no_secret(handler.text, JWT)
    assert "[REDACTED:JWT]" in handler.text


def test_non_propagating_logger_is_redacted_too(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_no_propagate", propagate=False)
    logger.addHandler(handler)

    logger.warning("pem\n%s", PEM_KEY)

    assert_no_secret(handler.text, "MIIEowIBAAKCAQEA1234567890abcdefghij")
    assert "[REDACTED:PRIVATE_KEY]" in handler.text


def test_multiple_handlers_receive_the_same_redacted_record(redaction_installed, clean_loggers):
    first = Capture()
    second = Capture()
    logger = clean_loggers("autorca.redaction.scope_multi", propagate=False)
    logger.addHandler(first)
    logger.addHandler(second)

    logger.warning("db %s", PASSWORD_LITERAL)

    assert_no_secret(first.text, "hunter2hunter2")
    assert first.text == second.text


def test_exception_message_and_traceback_are_redacted(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_exception", propagate=False)
    logger.addHandler(handler)

    try:
        raise RuntimeError(f"provider rejected key {AWS_KEY}")
    except RuntimeError:
        logger.exception("call failed with %s", AWS_KEY)

    assert_no_secret(handler.text, AWS_KEY)
    assert "Traceback (most recent call last)" in handler.text
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in handler.text


def test_chained_exception_is_redacted(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_chained", propagate=False)
    logger.addHandler(handler)

    try:
        try:
            raise ValueError(f"inner secret {BEARER}")
        except ValueError as inner:
            raise RuntimeError("outer failure") from inner
    except RuntimeError:
        logger.exception("analysis failed")

    assert_no_secret(handler.text, "abcdef1234567890xyzABC")
    assert "The above exception was the direct cause" in handler.text


def test_formatted_arguments_are_redacted(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_args", propagate=False)
    logger.addHandler(handler)

    logger.warning("header %s and count %d", BEARER, 7)
    logger.warning("%(header)s", {"header": f"Authorization: {BEARER}"})

    assert_no_secret(handler.text, "abcdef1234567890xyzABC")
    assert "count 7" in handler.text


def test_supported_secret_formats_are_redacted(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_formats", propagate=False)
    logger.addHandler(handler)

    for secret in (AWS_KEY, BEARER, GITHUB_TOKEN, JWT, PASSWORD_LITERAL):
        logger.warning("value: %s", secret)

    assert_no_secret(
        handler.text,
        AWS_KEY,
        "abcdef1234567890xyzABC",
        GITHUB_TOKEN,
        JWT,
        "hunter2hunter2",
    )


def test_record_is_redacted_once_not_per_handler(redaction_installed, clean_loggers):
    class CountingRedactor:
        def __init__(self) -> None:
            self.calls = 0
            self._inner = default_redactor()

        def redact_text(self, text):
            self.calls += 1
            return self._inner.redact_text(text)

    counting = CountingRedactor()
    install_log_redaction(counting)

    first = Capture()
    second = Capture()
    logger = clean_loggers("autorca.redaction.scope_once", propagate=False)
    logger.addHandler(first)
    logger.addHandler(second)

    logger.warning("aws key %s here", AWS_KEY)

    assert counting.calls == 1, f"التنقية اتنفذت {counting.calls} مرة بدل مرة واحدة"
    assert_no_secret(first.text, AWS_KEY)
    assert_no_secret(second.text, AWS_KEY)


def test_uninstall_restores_previous_factory(redaction_installed, clean_loggers):
    handler = Capture()
    logger = clean_loggers("autorca.redaction.scope_uninstall", propagate=False)
    logger.addHandler(handler)

    uninstall_log_redaction()
    try:
        logger.warning("aws key %s here", AWS_KEY)
    finally:
        install_log_redaction()

    assert AWS_KEY in handler.text
