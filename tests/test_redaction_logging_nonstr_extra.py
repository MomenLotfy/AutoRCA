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
import types
from collections import OrderedDict, namedtuple

import pytest

from redaction import (
    install_log_filter,
    install_log_redaction,
    uninstall_log_redaction,
)
from redaction.logging_filter import _STANDARD_RECORD_KEYS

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


def test_deeply_nested_containers_are_redacted(restore_logging, capture_logger):
    """مفيش حد للعمق: الحاوية على 6 مستويات بتتنقّى زي السطحية."""
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.depth", handler)

    deep = {"a": {"b": {"c": {"d": {"e": {"f": AWS_KEY}}}}}}
    logger.warning("deep", extra={"payload": deep})

    assert_no_secret(handler.text, AWS_KEY)
    assert handler.record.__dict__["payload"]["a"]["b"]["c"]["d"]["e"]["f"] == REDACTED_AWS


def test_self_referencing_container_in_extra_is_not_leaked(restore_logging, capture_logger):
    """
    حاوية جواها نفسها، والفورماتير بيطبع الحقل نفسه (%(payload)s). الحارس
    بيمنع الـrecursion، ولازم كمان مايرجّعش الكائن الخام.
    """
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.cycle", handler)

    payload = {"key": AWS_KEY}
    payload["self"] = payload
    logger.warning("cycle", extra={"payload": payload})

    assert_no_secret(handler.text, AWS_KEY)
    assert "[REDACTED:CIRCULAR_REFERENCE]" in handler.text


def test_mutually_referencing_containers_are_not_leaked(restore_logging, capture_logger):
    """a↔b: المرجع المتبادل بيتقفل بعلامة، والسر مايظهرش."""
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.cycle2", handler)

    a = {"key": AWS_KEY}
    b = {"back": a}
    a["forward"] = b
    logger.warning("cycle", extra={"payload": a})

    assert_no_secret(handler.text, AWS_KEY)
    assert "[REDACTED:CIRCULAR_REFERENCE]" in handler.text


def test_mapping_proxy_values_are_redacted_and_keep_their_type(restore_logging, capture_logger):
    """MappingProxyType مش dict، بس هو Mapping: لازم يتغطى ويفضل mappingproxy."""
    install_log_redaction()
    handler = Capture("%(message)s|ctx=%(context)s")
    logger = capture_logger("autorca.n2.proxy", handler)

    logger.warning("login ok", extra={"context": types.MappingProxyType({"token": AWS_KEY})})

    assert_no_secret(handler.text, AWS_KEY)
    assert isinstance(handler.record.__dict__["context"], types.MappingProxyType)


class ExplodingDict(dict):
    def items(self):
        raise RuntimeError("items() انفجرت")


def test_container_that_raises_while_iterating_does_not_break_logging(restore_logging, capture_logger):
    """
    logging مايرميش استثناء من استدعاء تسجيل. لو الحاوية رمت أثناء التكرار،
    السجل بيتكتب بقيمة آمنة بدل ما الاستثناء يوصل للمتصل.
    """
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.boom", handler)

    logger.warning("login ok", extra={"payload": ExplodingDict(token=AWS_KEY)})

    assert_no_secret(handler.text, AWS_KEY)
    assert "[REDACTED:UNREADABLE_VALUE]" in handler.text


def test_namedtuple_keeps_its_type_and_fields(restore_logging, capture_logger):
    """namedtuple: بيرجع بنفس النوع، فالفورماتير اللي بيقرأ record.payload.x يفضل شغال."""
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.namedtuple", handler)

    Point = namedtuple("Point", "x y")
    logger.warning("login ok", extra={"payload": Point(AWS_KEY, 2)})

    assert_no_secret(handler.text, AWS_KEY)
    cleaned = handler.record.__dict__["payload"]
    assert isinstance(cleaned, Point)
    assert cleaned.x == REDACTED_AWS
    assert cleaned.y == 2


class SecretSet(set):
    pass


def test_set_subclass_keeps_its_type(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.setsub", handler)

    logger.warning("login ok", extra={"payload": SecretSet([AWS_KEY])})

    assert_no_secret(handler.text, AWS_KEY)
    cleaned = handler.record.__dict__["payload"]
    assert isinstance(cleaned, SecretSet)


class CopyReturnsSelf(dict):
    def copy(self):
        return self


def test_caller_object_is_never_mutated(restore_logging, capture_logger):
    """
    كائن المتصل مايتلمسش: التنقية بتبني كائن جديد، حتى لو copy() بتاع الصنف
    بيرجّع نفس الكائن.
    """
    install_log_redaction()
    handler = Capture("%(message)s|payload=%(payload)s")
    logger = capture_logger("autorca.n2.selfcopy", handler)

    payload = CopyReturnsSelf(token=AWS_KEY)
    logger.warning("login ok", extra={"payload": payload})

    assert payload == {"token": AWS_KEY}, "كائن المتصل اتغيّر"
    assert_no_secret(handler.text, AWS_KEY)


def test_ordered_dict_values_are_redacted_and_keep_their_type(restore_logging, capture_logger):
    """OrderedDict من الـstdlib: subclass لحاوية، بيتنقّى ويفضل OrderedDict."""
    install_log_redaction()
    handler = Capture("%(message)s|ctx=%(context)s")
    logger = capture_logger("autorca.n2.ordered_dict", handler)

    context = OrderedDict([("key", AWS_KEY), ("note", "login")])
    logger.warning("login ok", extra={"context": context})

    assert_no_secret(handler.text, AWS_KEY)
    cleaned = handler.record.__dict__["context"]
    assert isinstance(cleaned, OrderedDict), "النوع لازم يفضل OrderedDict"
    assert list(cleaned) == ["key", "note"], "الترتيب محفوظ"
    assert cleaned["key"] == REDACTED_AWS


def test_ordered_dict_message_is_redacted_and_stays_ordered(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.n2.ordered_msg", handler)

    logger.warning(OrderedDict([("key", AWS_KEY)]))

    assert_no_secret(handler.text, AWS_KEY)
    message = handler.record.__dict__["msg"]
    assert isinstance(message, OrderedDict)
    assert message["key"] == REDACTED_AWS


def test_extra_taskname_field_is_never_left_raw(restore_logging, capture_logger):
    """
    taskName حقل قياسي في 3.12+ بس. على 3.10/3.11 logging بيقبله كـextra،
    فلازم يتنقّى. على 3.12+ logging بيرفضه من الأصل، والاختبار بيتأكد من ده.
    """
    install_log_redaction()
    handler = Capture("%(message)s|task=%(taskName)s")
    logger = capture_logger("autorca.n2.taskname", handler)

    if "taskName" in _STANDARD_RECORD_KEYS:
        with pytest.raises(KeyError):
            logger.warning("login ok", extra={"taskName": AWS_KEY})
        return

    logger.warning("login ok", extra={"taskName": AWS_KEY})
    assert_no_secret(handler.text, AWS_KEY)


def test_standard_keys_are_exactly_what_logging_refuses_in_extra():
    """
    الخاصية اللي مجموعة الحقول القياسية مبنية عليها، متحقَّق منها عمليًا:
    كل مفتاح فيها بيرفضه logging.Logger.makeRecord لما ييجي في extra
    (KeyError)، ومفاتيح extra العادية بتعدي. لو المفتاح مش قياسي على
    الإصدار الحالي ومش بيرفضه logging، فهو ثغرة (زي taskName قبل 3.12).
    """
    logger = logging.getLogger("autorca.n2.property")
    probe = logging.LogRecord("x", 0, __file__, 1, "", (), None)
    refused = set()
    # القياس بـfactory قياسي: صنفنا بيحوّل exc_text لـproperty، فمابيبقاش في
    # __dict__ وmakeRecord بيقبله — والحالة دي متغطية باختبارات exc_text،
    # مش بتتناقض مع الخاصية.
    previous_factory = logging.getLogRecordFactory()
    logging.setLogRecordFactory(logging.LogRecord)
    try:
        for key in sorted(_STANDARD_RECORD_KEYS):
            try:
                logger.makeRecord(
                    "autorca.n2.property", logging.INFO, __file__, 1, "m", (), None, None,
                    {key: "x"},
                )
            except KeyError:
                refused.add(key)
    finally:
        logging.setLogRecordFactory(previous_factory)
    assert refused == set(_STANDARD_RECORD_KEYS), (
        "مفاتيح في المجموعة مش بيرفضها logging فبتتساب خام: "
        f"{sorted(set(_STANDARD_RECORD_KEYS) - refused)}"
    )
    assert set(_STANDARD_RECORD_KEYS) <= set(probe.__dict__) | {"message", "asctime"}
