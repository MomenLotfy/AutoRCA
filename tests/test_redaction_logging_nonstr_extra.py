"""
اختبارات الثغرتين N1/N2: رسالة غير نصية، وقيم extra.

الثغرة N1: رسالة السجل لو كانت dict أو bytes، التنقية كانت بتستثنيها
(شرط isinstance(message, str))، فالسر كان بيطبع زي ما هو سواء الفورماتير
نادى getMessage أو قرأ vars(record).

الثغرة N2: قيم extra كانت بتتكتب في قاموس السجل زي ما هي، فأي فورماتير
بيقرأ الحقل بـ%(key)s كان بيطبع السر الخام.

كل الأسرار هنا اصطناعية ومش بتتغير من أي مصدر خارجي.
"""

from __future__ import annotations

import json
import logging

import pytest

from redaction import (
    install_log_filter,
    install_log_redaction,
    uninstall_log_redaction,
)

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
BEARER = "Bearer abcdef1234567890xyzABC"
REDACTED_AWS = "[REDACTED:AWS_ACCESS_KEY_ID]"


class Capture(logging.Handler):
    """handler بيحفظ النص المنسّق كامل والسجل نفسه."""

    def __init__(self, fmt: str = "%(message)s") -> None:
        super().__init__()
        self.lines: list[str] = []
        self.records: list[logging.LogRecord] = []
        self.setFormatter(logging.Formatter(fmt))

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)
        self.lines.append(self.format(record))

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    @property
    def record(self) -> logging.LogRecord:
        return self.records[-1]


@pytest.fixture
def restore_logging():
    factory_before = logging.getLogRecordFactory()
    try:
        yield
    finally:
        uninstall_log_redaction()
        logging.setLogRecordFactory(factory_before)


@pytest.fixture
def capture_logger():
    created: list[logging.Logger] = []

    def build(name: str, handler: logging.Handler):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.filters.clear()
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        logger.addHandler(handler)
        created.append(logger)
        return logger

    try:
        yield build
    finally:
        for logger in created:
            logger.handlers.clear()
            logger.filters.clear()
            logger.propagate = True
            logger.setLevel(logging.NOTSET)


def assert_no_secret(text: str, *secrets: str) -> None:
    for secret in secrets:
        assert secret not in text, f"السر ظهر زي ما هو في: {text!r}"


# ---------------------------------------------------------------------------
# N1: رسالة غير نصية
# ---------------------------------------------------------------------------


def test_dict_message_is_redacted_and_stays_a_dict(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.n1.dict_msg", handler)

    logger.warning({"password": AWS_KEY, "note": "login"})

    assert_no_secret(handler.text, AWS_KEY)
    assert REDACTED_AWS in handler.text
    message = handler.record.__dict__["msg"]
    assert isinstance(message, dict), "نوع الرسالة لازم يفضل dict"
    assert message["password"] == REDACTED_AWS
    assert message["note"] == "login", "القيمة اللي مالهاش سر ماتتغيرش"


def test_bytes_message_is_redacted_and_stays_bytes(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.n1.bytes_msg", handler)

    logger.warning(b"authorization=" + BEARER.encode())

    assert_no_secret(handler.text, "abcdef1234567890xyzABC")
    message = handler.record.__dict__["msg"]
    assert isinstance(message, bytes), "نوع الرسالة لازم يفضل bytes"
    assert b"[REDACTED:" in message


def test_bytearray_message_is_redacted_and_stays_bytearray(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.n1.bytearray_msg", handler)

    logger.warning(bytearray(b"key=" + AWS_KEY.encode()))

    assert_no_secret(handler.text, AWS_KEY)
    message = handler.record.__dict__["msg"]
    assert isinstance(message, bytearray), "نوع الرسالة لازم يفضل bytearray"


def test_nested_container_message_is_redacted(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.n1.nested_msg", handler)

    logger.warning({"items": [{"key": AWS_KEY}, {"key": "plain"}], "count": 2})

    assert_no_secret(handler.text, AWS_KEY)
    message = handler.record.__dict__["msg"]
    assert isinstance(message, dict)
    assert message["items"][0]["key"] == REDACTED_AWS
    assert message["items"][1]["key"] == "plain"
    assert message["count"] == 2


class SecretObject:
    """كائن نوعه مخصص: القاموس بيسيبه بنوعه، والنص المنسّق هو اللي بيتنقّى."""

    def __init__(self, secret: str) -> None:
        self.secret = secret

    def __str__(self) -> str:
        return f"SecretObject(secret={self.secret})"


def test_custom_object_message_is_redacted_in_rendered_output(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.n1.object_msg", handler)
    payload = SecretObject(AWS_KEY)

    logger.warning(payload)

    assert_no_secret(handler.text, AWS_KEY)
    assert handler.record.__dict__["msg"] is payload, "الكائن المخصص بيتساب بنوعه في القاموس"


def test_vars_record_serialisation_has_no_secret(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.n1.vars", handler)

    logger.warning({"password": AWS_KEY}, extra={"api_key": AWS_KEY, "blob": AWS_KEY.encode()})

    dumped = json.dumps(
        {key: value for key, value in handler.record.__dict__.items() if not key.startswith("_autorca_")},
        default=str,
    )
    assert_no_secret(dumped, AWS_KEY)


# ---------------------------------------------------------------------------
# N2: قيم extra
# ---------------------------------------------------------------------------


def test_extra_string_field_is_redacted_and_stays_a_string(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture("%(message)s|api_key=%(api_key)s")
    logger = capture_logger("autorca.n2.extra_str", handler)

    logger.warning("login ok", extra={"api_key": AWS_KEY})

    assert_no_secret(handler.text, AWS_KEY)
    assert handler.text.endswith("api_key=" + REDACTED_AWS)
    assert isinstance(handler.record.__dict__["api_key"], str)


def test_extra_bytes_field_is_redacted_and_stays_bytes(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture("%(message)s|blob=%(blob)s")
    logger = capture_logger("autorca.n2.extra_bytes", handler)

    logger.warning("login ok", extra={"blob": AWS_KEY.encode()})

    assert_no_secret(handler.text, AWS_KEY)
    assert isinstance(handler.record.__dict__["blob"], bytes)


def test_extra_container_fields_are_redacted_and_keep_their_types(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture("%(message)s|ctx=%(context)s|tags=%(tags)s")
    logger = capture_logger("autorca.n2.extra_container", handler)

    logger.warning(
        "login ok",
        extra={"context": {"key": AWS_KEY}, "tags": [AWS_KEY, "public"]},
    )

    assert_no_secret(handler.text, AWS_KEY)
    assert handler.record.__dict__["context"] == {"key": REDACTED_AWS}
    assert handler.record.__dict__["tags"] == [REDACTED_AWS, "public"]
    assert isinstance(handler.record.__dict__["context"], dict)
    assert isinstance(handler.record.__dict__["tags"], list)


def test_extra_non_secret_values_are_unchanged(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture("%(message)s|req=%(request_id)s|attempt=%(attempt)s")
    logger = capture_logger("autorca.n2.extra_control", handler)

    logger.warning("retry", extra={"request_id": "req-1234", "attempt": 3})

    assert handler.text.endswith("req=req-1234|attempt=3")
    assert handler.record.__dict__["request_id"] == "req-1234"
    assert handler.record.__dict__["attempt"] == 3


def test_extra_is_redacted_on_records_that_bypass_the_factory(restore_logging, capture_logger):
    """سجل مبني بالإيد (مش من الـfactory) بيتنقّى بالفلتر، وextra معاه."""
    handler = Capture("%(message)s|api_key=%(api_key)s")
    logger = capture_logger("autorca.n2.extra_filter", handler)
    install_log_filter(logger)

    record = logging.LogRecord(
        "autorca.n2.extra_filter",
        logging.WARNING,
        __file__,
        1,
        "login ok",
        (),
        None,
    )
    record.__dict__["api_key"] = AWS_KEY
    logger.handle(record)

    assert_no_secret(handler.text, AWS_KEY)


def test_extra_custom_object_field_stays_outside_the_guard(restore_logging, capture_logger):
    """
    حد معروف ومقصود: قيمة extra اللي نوعها كائن مخصص بتتساب في القاموس بنوعها،
    ففورماتير بيقرأها بـ%(key)s بيطبع str(الكائن) زي ما هو. الاختبار ده بيثبت
    الحد بدل ما يتحسب ضمانة.
    """
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.extra_object", handler)

    logger.warning("login ok", extra={"payload": SecretObject(AWS_KEY)})

    assert AWS_KEY in handler.text


def test_container_depth_limit_is_documented(restore_logging, capture_logger):
    """
    التنقية جوه الحاويات المدمجة على عمق 3 مستويات. الأعمق من كده بيتساب،
    والحد مكتوب في docstring الملف.
    """
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.depth", handler)

    shallow = {"a": {"b": AWS_KEY}}
    deep = {"a": {"b": {"c": {"d": AWS_KEY}}}}
    logger.warning("shallow", extra={"payload": shallow})
    logger.warning("deep", extra={"payload": deep})

    assert_no_secret(handler.lines[0], AWS_KEY)
    assert AWS_KEY in handler.lines[1]
