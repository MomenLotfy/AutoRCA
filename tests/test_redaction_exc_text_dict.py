"""
اختبارات تسريب exc_text الخام من قاموس السجل.

الثغرة: record.exc_text بيرجّع المتنقّي، لكن record.__dict__["exc_text"] كان
بيفضل شايل الترايس باك الخام لو السجل اتعمل أو اتعاد بناؤه من قاموس فيه exc_text
(logging.makeLogRecord بيعمل __dict__.update بعد الـfactory). أي consumer بيقرأ
vars(record) أو بيعيد بناء السجل من القاموس (JSON formatter، QueueHandler) كان
بيشوف السر.

الحماية الجديدة: قاموس السجل نفسه بينقّي exc_text لحظة الكتابة، فالنص الخام
مابيدخلش القاموس من الأصل.
"""

from __future__ import annotations

import json
import logging
import pickle

import pytest

from redaction import install_log_filter, install_log_redaction, uninstall_log_redaction

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
BEARER = "Bearer abcdef1234567890xyzABC"
RAW_TRACEBACK = "Traceback (most recent call last):\nRuntimeError: boom " + AWS_KEY


def raw_record(**overrides):
    payload = {
        "name": "autorca.excdict.made",
        "msg": "failed",
        "args": (),
        "levelno": logging.ERROR,
        "levelname": "ERROR",
        "pathname": "made.py",
        "lineno": 3,
        "exc_info": None,
        "exc_text": RAW_TRACEBACK,
    }
    payload.update(overrides)
    return logging.makeLogRecord(payload)


class JsonHandler(logging.Handler):
    """formatter بياخد قاموس السجل كله، زي ما JSON loggers بتعمل."""

    def __init__(self) -> None:
        super().__init__()
        self.payload = ""
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)
        self.payload = json.dumps({key: str(value) for key, value in vars(record).items()})


class Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []
        self.records: list[logging.LogRecord] = []
        self.setFormatter(logging.Formatter("%(name)s|%(levelname)s|%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)
        self.lines.append(self.format(record))

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def assert_clean(text: str) -> None:
    assert AWS_KEY not in text, f"السر ظهر زي ما هو في: {text!r}"


@pytest.fixture
def redaction(monkeypatch):
    factory_before = logging.getLogRecordFactory()
    previous = install_log_redaction()
    try:
        yield
    finally:
        uninstall_log_redaction(previous)
        logging.setLogRecordFactory(factory_before)


@pytest.fixture
def logger_for():
    created: list[logging.Logger] = []

    def build(name: str, handler: logging.Handler, *, propagate: bool = False):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.filters.clear()
        logger.setLevel(logging.DEBUG)
        logger.propagate = propagate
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


# ---------------------------------------------------------------------------
# المسارات اللي كانت بتسرّب
# ---------------------------------------------------------------------------


def test_dict_key_is_redacted_after_make_log_record(redaction):
    record = raw_record()

    assert_clean(str(record.__dict__.get("exc_text")))
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in record.__dict__["exc_text"]


def test_vars_does_not_expose_raw_exc_text(redaction):
    record = raw_record()

    assert_clean(str(vars(record)))


def test_json_formatter_over_vars_is_clean(redaction, logger_for):
    handler = JsonHandler()
    logger = logger_for("autorca.excdict.json", handler)

    logger.handle(raw_record())

    assert_clean(handler.payload)


def test_queue_style_reconstruction_is_clean(redaction):
    record = raw_record()
    copied = dict(record.__dict__)          # QueueHandler.prepare

    uninstall_log_redaction()                # العملية التانية: مفيش خطّاف
    rebuilt = logging.makeLogRecord(copied)
    formatted = logging.Formatter("%(name)s|%(message)s").format(rebuilt)

    assert_clean(formatted)
    assert "Traceback (most recent call last)" in formatted


def test_direct_dict_assignment_is_redacted(redaction):
    record = logging.getLogRecordFactory()("autorca.excdict.assign", 40, "p.py", 1, "failed", (), None)

    record.__dict__["exc_text"] = RAW_TRACEBACK

    assert_clean(str(vars(record)))


def test_extra_field_named_exc_text_is_redacted(redaction, logger_for):
    handler = Capture()
    logger = logger_for("autorca.excdict.extra", handler)

    logger.warning("hello", extra={"exc_text": RAW_TRACEBACK})

    assert_clean(str(vars(handler.records[0])))
    assert_clean(handler.text)


def test_setdefault_path_is_redacted(redaction):
    record = logging.getLogRecordFactory()("autorca.excdict.setdefault", 40, "p.py", 1, "failed", (), None)

    record.__dict__.setdefault("exc_text", RAW_TRACEBACK)

    assert_clean(str(vars(record)))


# ---------------------------------------------------------------------------
# السلوك اللي لازم يفضل زي ما هو
# ---------------------------------------------------------------------------


def test_exc_text_attribute_still_redacted_and_diagnostic(redaction, logger_for):
    handler = Capture()
    logger = logger_for("autorca.excdict.attr", handler)

    try:
        raise RuntimeError("boom " + AWS_KEY)
    except RuntimeError:
        logger.exception("failed")

    record = handler.records[0]
    assert_clean(record.exc_text or "")
    assert_clean(handler.text)
    assert "Traceback (most recent call last)" in handler.text
    assert "RuntimeError" in handler.text, "نوع الاستثناء لازم يفضل ظاهر"


def test_exc_text_setter_still_redacts(redaction):
    record = logging.getLogRecordFactory()("autorca.excdict.setter", 40, "p.py", 1, "failed", (), None)

    record.exc_text = RAW_TRACEBACK

    assert_clean(record.exc_text or "")
    assert_clean(str(vars(record)))


def test_repeated_formatting_is_idempotent(redaction, logger_for):
    first, second = Capture(), Capture()
    logger = logger_for("autorca.excdict.repeat", first)
    logger.addHandler(second)

    logger.handle(raw_record())

    assert first.text == second.text
    assert_clean(first.text)
    assert first.text.count("[REDACTED:AWS_ACCESS_KEY_ID]") == 1


def test_third_party_factory_record_is_guarded(redaction, logger_for):
    base = logging.LogRecord

    def foreign(*args, **kwargs):
        return base(*args, **kwargs)

    logging.setLogRecordFactory(foreign)
    install_log_redaction()

    handler = JsonHandler()
    logger = logger_for("autorca.excdict.foreign", handler)
    logger.handle(raw_record())

    assert_clean(handler.payload)


def test_third_party_subclass_record_is_guarded(redaction, logger_for):
    class Vendor(logging.LogRecord):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.vendor_field = "v1"

    def vendor_factory(*args, **kwargs):
        return Vendor(*args, **kwargs)

    logging.setLogRecordFactory(vendor_factory)
    install_log_redaction()

    handler = JsonHandler()
    logger = logger_for("autorca.excdict.vendor", handler)
    logger.handle(raw_record())

    assert_clean(handler.payload)
    record = handler.records[0]
    assert isinstance(record, Vendor), "الوراثة لازم تفضل عشان isinstance"
    assert record.vendor_field == "v1"


def test_pickled_record_does_not_carry_raw_exc_text(redaction):
    record = raw_record()

    restored = pickle.loads(pickle.dumps(record))

    assert_clean(str(vars(restored)))
    assert_clean(restored.exc_text or "")


def test_non_secret_exc_text_is_untouched(redaction):
    record = raw_record(exc_text="Traceback (most recent call last):\nValueError: plain failure")

    assert record.__dict__["exc_text"] == "Traceback (most recent call last):\nValueError: plain failure"
    assert "[REDACTED" not in str(vars(record))


def test_other_fields_keep_their_types(redaction):
    record = logging.getLogRecordFactory()("autorca.excdict.types", 30, "p.py", 1, "msg %s", (7,), None)

    assert record.levelno == 30
    assert isinstance(record.__dict__["created"], float)
    assert record.getMessage() == "msg 7"


# ---------------------------------------------------------------------------
# P2 — الإسناد بالسمة على سجل من صنف مكتبة تانية
# ---------------------------------------------------------------------------


class VendorRecord(logging.LogRecord):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.vendor_field = "v1"


class SlottedRecord(logging.LogRecord):
    __slots__ = ("exc_text",)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


def test_attribute_assignment_on_foreign_factory_record_is_redacted(redaction):
    logging.setLogRecordFactory(lambda *a, **k: VendorRecord(*a, **k))
    install_log_redaction()

    record = logging.getLogRecordFactory()("autorca.p2.factory", 40, "p.py", 1, "failed", (), None)
    record.exc_text = RAW_TRACEBACK

    assert_clean(str(vars(record)))
    assert_clean(record.exc_text or "")


def test_attribute_assignment_after_a_filtered_logger_is_redacted(redaction, logger_for):
    handler = Capture()
    logger = logger_for("autorca.p2.filtered", handler)
    install_log_redaction()
    install_log_filter(logger)

    record = VendorRecord("autorca.p2.filtered", 40, "p.py", 1, "failed", (), None)
    logger.handle(record)                 # الفلتر بيمرّ عليه ويحوّله للصنف المحروس
    record.exc_text = RAW_TRACEBACK

    assert_clean(str(vars(record)))
    assert_clean(record.exc_text or "")


def test_attribute_assignment_on_slotted_foreign_class_is_redacted(redaction):
    logging.setLogRecordFactory(lambda *a, **k: SlottedRecord(*a, **k))
    install_log_redaction()

    record = logging.getLogRecordFactory()("autorca.p2.slots", 40, "p.py", 1, "failed", (), None)
    record.exc_text = RAW_TRACEBACK

    assert_clean(str(getattr(record, "exc_text", "")))


def test_bytes_exc_text_write_is_redacted(redaction):
    record = logging.getLogRecordFactory()("autorca.p2.bytes", 40, "p.py", 1, "failed", (), None)

    record.__dict__["exc_text"] = b"raw " + AWS_KEY.encode()

    stored = record.__dict__["exc_text"]
    assert isinstance(stored, bytes), "نوع القيمة لازم يفضل bytes"
    assert_clean(stored.decode("utf-8", "replace"))


def test_guarded_foreign_class_keeps_isinstance_and_pickle(redaction):
    logging.setLogRecordFactory(lambda *a, **k: VendorRecord(*a, **k))
    install_log_redaction()

    record = logging.getLogRecordFactory()("autorca.p2.pickle", 40, "p.py", 1, "failed", (), None)
    record.exc_text = RAW_TRACEBACK

    assert isinstance(record, VendorRecord)
    assert type(record) is not VendorRecord, "الصنف المحروس هو اللي بيمسك الإسناد بالسمة"
    assert record.vendor_field == "v1"

    restored = pickle.loads(pickle.dumps(record))
    assert isinstance(restored, VendorRecord)
    assert_clean(str(vars(restored)))


def test_record_never_passing_through_auto_rca_is_outside_the_guard(redaction):
    """
    حدّ معروف: سجل مكتبة تانية اتعمل واتكتب عليه قبل ما يعدّي على الـfactory أو
    على فلتر مثبت، مابنشوفهوش أصلاً. نفس نمط اختبار factory اللي بيتثبت بعدنا.
    """
    record = VendorRecord("autorca.p2.outside", 40, "p.py", 1, "failed", (), None)
    record.exc_text = RAW_TRACEBACK

    assert AWS_KEY in str(vars(record)), "الحدّ ده لازم يفضل موثّق باختبار"
