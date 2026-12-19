"""
اختبارات حدّ التنقية الثاني: لحظة الصياغة، مش لحظة الإنشاء بس.

الثغرتين اللي الاختبارات دي بتغطيها:

1) مكتبة تانية حطّت LogRecordFactory قبل AutoRCA. السجل بيطلع من غير صنفنا،
   فـexc_text بيتحسب خام في الفورماتير والترايس باك بيتطبع بالسر.
2) logging.makeLogRecord() بينشئ السجل بالـfactory (فيتنقّى) وبعدها بيعمل
   rv.__dict__.update(d) اللي بيرجّع الرسالة الخام، وعلامة التنقية بتفضل
   موجودة — يعني فلتر بيعتمد على العلامة بس هيتخطاه.

كل الأسرار هنا اصطناعية ومش بتتغير من أي مصدر خارجي.
"""

from __future__ import annotations

import logging

import pytest

from redaction import (
    RedactionLogRecord,
    default_redactor,
    install_log_filter,
    install_log_redaction,
    uninstall_log_redaction,
)

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
BEARER = "Bearer abcdef1234567890xyzABC"
PASSWORD_LITERAL = "password=hunter2hunter2"


class Capture(logging.Handler):
    """handler بيحفظ النص المنسّق كامل (بما فيه الترايس باك) والسجل نفسه."""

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


def assert_no_secret(text: str, *secrets: str) -> None:
    for secret in secrets:
        assert secret not in text, f"السر ظهر زي ما هو في: {text!r}"


@pytest.fixture
def restore_logging():
    """يرجّع الـfactory والـredactor زي ما كانوا بعد كل اختبار."""
    factory_before = logging.getLogRecordFactory()
    previous = None
    try:
        yield
    finally:
        uninstall_log_redaction(previous)
        logging.setLogRecordFactory(factory_before)


@pytest.fixture
def capture_logger():
    """logger معزول: بدون handlers موروثة وبدون propagation."""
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
# الثغرة 1: factory تالت متثبت قبلنا
# ---------------------------------------------------------------------------


def test_foreign_factory_message_is_redacted(restore_logging, capture_logger):
    base = logging.getLogRecordFactory()

    def foreign(*args, **kwargs):
        return base(*args, **kwargs)

    logging.setLogRecordFactory(foreign)
    previous = install_log_redaction()
    assert previous is foreign, "الـfactory السابق لازم يترجّع زي ما هو"

    handler = Capture()
    logger = capture_logger("autorca.boundary.foreign_msg", handler)
    logger.warning("provider key %s", AWS_KEY)

    assert_no_secret(handler.text, AWS_KEY)
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in handler.text


def test_foreign_factory_traceback_is_redacted(restore_logging, capture_logger):
    base = logging.getLogRecordFactory()

    def foreign(*args, **kwargs):
        return base(*args, **kwargs)

    logging.setLogRecordFactory(foreign)
    install_log_redaction()

    handler = Capture()
    logger = capture_logger("autorca.boundary.foreign_tb", handler)
    try:
        raise RuntimeError(f"provider rejected {AWS_KEY}")
    except RuntimeError:
        logger.exception("call failed")

    assert_no_secret(handler.text, AWS_KEY)
    assert "Traceback (most recent call last)" in handler.text
    assert "RuntimeError" in handler.text, "نوع الاستثناء لازم يفضل ظاهر للتشخيص"


def test_foreign_factory_record_is_promoted_to_redaction_record(restore_logging, capture_logger):
    base = logging.getLogRecordFactory()

    def foreign(*args, **kwargs):
        return base(*args, **kwargs)

    logging.setLogRecordFactory(foreign)
    install_log_redaction()

    handler = Capture()
    logger = capture_logger("autorca.boundary.foreign_class", handler)
    logger.warning("key %s", AWS_KEY)

    record = handler.records[0]
    assert isinstance(record, RedactionLogRecord)
    assert record.name == "autorca.boundary.foreign_class"
    assert record.levelno == logging.WARNING


def test_foreign_factory_subclass_keeps_its_behavior(restore_logging, capture_logger):
    """
    subclass خاص بمكتبة تانية: بياخد صنف فرعي محروس بيضيف property exc_text
    (الحل الوحيد اللي بيمسك الإسناد بالسمة)، لكن الوراثة والحقول والسلوك
    بتاع المكتبة التانية بيفضلوا زي ما هم.
    """

    class VendorRecord(logging.LogRecord):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.vendor_trace = "vendor-1"

    def vendor_factory(*args, **kwargs):
        return VendorRecord(*args, **kwargs)

    logging.setLogRecordFactory(vendor_factory)
    install_log_redaction()

    handler = Capture()
    logger = capture_logger("autorca.boundary.vendor", handler)
    try:
        raise RuntimeError(f"boom {AWS_KEY}")
    except RuntimeError:
        logger.exception("failed with %s", AWS_KEY)

    record = handler.records[0]
    assert isinstance(record, VendorRecord), "الوراثة لازم تفضل، عشان isinstance يشتغل"
    assert type(record) is not VendorRecord, "الصنف المحروس بيضيف property للـexc_text"
    assert record.vendor_trace == "vendor-1", "حقول المكتبة التانية زي ما هي"
    assert_no_secret(handler.text, AWS_KEY)
    assert "Traceback (most recent call last)" in handler.text


def test_previous_factory_is_called_once_per_record(restore_logging, capture_logger):
    base = logging.getLogRecordFactory()
    calls = {"n": 0}

    def foreign(*args, **kwargs):
        calls["n"] += 1
        return base(*args, **kwargs)

    logging.setLogRecordFactory(foreign)
    install_log_redaction()

    handler = Capture()
    logger = capture_logger("autorca.boundary.chain", handler)
    logger.warning("hello %s", "world")

    assert calls["n"] == 1, f"الـfactory السابق اتنادى {calls['n']} مرة بدل مرة"


def test_factory_installed_after_ours_keeps_logger_filter_redacting(
    restore_logging, capture_logger
):
    """
    factory اتحط بعدنا بيلغي خطّافنا (logging عنده خانة واحدة). الحد الوحيد
    الباقي هو الفلتر المتثبت على الـlogger، وده اللي بنختبره هنا بصراحة.
    """
    install_log_redaction()

    base = logging.LogRecord

    def late_factory(*args, **kwargs):
        return base(*args, **kwargs)

    logging.setLogRecordFactory(late_factory)

    handler = Capture()
    logger = capture_logger("autorca.boundary.late_factory", handler)
    install_log_filter(logger)

    logger.warning("key %s", AWS_KEY)
    assert_no_secret(handler.text, AWS_KEY)


def test_repeated_installation_is_idempotent(restore_logging):
    first_previous = install_log_redaction()
    installed = logging.getLogRecordFactory()
    second_previous = install_log_redaction()

    assert logging.getLogRecordFactory() is installed
    assert second_previous is installed, "التثبيت التاني بيرجّع المتثبت مش يلفّه تاني"
    if first_previous is not installed:
        # إحنا اللي ثبّتنا الخطّاف: لازم يكون لفّ اللي كان قبله، مش يرميه
        assert getattr(installed, "_autorca_previous_factory", None) is first_previous


def test_reinstallation_after_uninstall_keeps_working(restore_logging, capture_logger):
    previous = install_log_redaction()
    uninstall_log_redaction(previous)
    install_log_redaction()

    handler = Capture()
    logger = capture_logger("autorca.boundary.reinstall", handler)
    logger.warning("key %s", AWS_KEY)

    assert_no_secret(handler.text, AWS_KEY)


# ---------------------------------------------------------------------------
# الثغرة 2: logging.makeLogRecord()
# ---------------------------------------------------------------------------


def _make_record(**overrides):
    payload = {
        "name": "autorca.boundary.made",
        "msg": "made by hand",
        "args": (),
        "levelno": logging.WARNING,
        "levelname": "WARNING",
        "pathname": "made.py",
        "lineno": 7,
        "exc_info": None,
        "exc_text": None,
    }
    payload.update(overrides)
    return logging.makeLogRecord(payload)


def test_make_log_record_redacts_message(restore_logging):
    install_log_redaction()
    record = _make_record(msg=f"raw {AWS_KEY}")

    assert_no_secret(record.getMessage(), AWS_KEY)
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in record.getMessage()


def test_make_log_record_redacts_args(restore_logging):
    install_log_redaction()
    record = _make_record(msg="header %s", args=(BEARER,))

    assert_no_secret(record.getMessage(), "abcdef1234567890xyzABC")
    assert "[REDACTED:TOKEN]" in record.getMessage()


def test_make_log_record_redacts_exception_message(restore_logging):
    install_log_redaction()
    try:
        raise RuntimeError(f"boom {AWS_KEY}")
    except RuntimeError:
        exc_info = __import__("sys").exc_info()

    record = _make_record(msg="failed", exc_info=exc_info)
    assert_no_secret(record.exc_text or "", AWS_KEY)
    assert "Traceback (most recent call last)" in (record.exc_text or "")


def test_make_log_record_traceback_through_handler(restore_logging, capture_logger):
    install_log_redaction()
    try:
        raise RuntimeError(f"provider rejected {AWS_KEY}")
    except RuntimeError:
        exc_info = __import__("sys").exc_info()

    handler = Capture()
    logger = capture_logger("autorca.boundary.made_tb", handler)
    logger.handle(_make_record(msg="failed", exc_info=exc_info))

    assert_no_secret(handler.text, AWS_KEY)
    assert "Traceback (most recent call last)" in handler.text
    assert "RuntimeError" in handler.text


def test_make_log_record_through_full_pipeline(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.boundary.made_pipeline", handler)

    logger.handle(_make_record(msg=f"raw {AWS_KEY}"))
    logger.handle(_make_record(msg="token %s", args=(BEARER,)))
    logger.handle(_make_record(msg=PASSWORD_LITERAL))

    assert_no_secret(handler.text, AWS_KEY, "abcdef1234567890xyzABC", "hunter2hunter2")


def test_make_log_record_redacts_raw_exc_text_without_exc_info(restore_logging, capture_logger):
    """سجل جاي ومعه exc_text جاهز ونصه خام، من غير exc_info أصلاً."""
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.boundary.made_exc_text", handler)

    record = _make_record(
        msg="failed",
        exc_text="Traceback (most recent call last):\nRuntimeError: boom " + AWS_KEY,
    )
    logger.handle(record)

    assert_no_secret(handler.text, AWS_KEY)
    assert "Traceback (most recent call last)" in handler.text


def test_record_mutated_after_creation_is_redacted(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.boundary.mutated", handler)

    record = logging.getLogRecordFactory()(
        "autorca.boundary.mutated", logging.WARNING, "p.py", 1, "safe message", (), None, None
    )
    record.msg = "raw " + AWS_KEY
    logger.handle(record)

    assert_no_secret(handler.text, AWS_KEY)


def test_make_log_record_keeps_diagnostics(restore_logging):
    install_log_redaction()
    record = _make_record(msg="worker %s finished in %d ms", args=("w-1", 12))

    message = record.getMessage()
    assert "w-1" in message
    assert "12" in message
    assert record.name == "autorca.boundary.made"
    assert record.levelno == logging.WARNING


def test_make_log_record_redacts_only_once_per_emit(restore_logging, capture_logger):
    class CountingRedactor:
        def __init__(self) -> None:
            self.calls = 0
            self._inner = default_redactor()

        def redact_text(self, text):
            self.calls += 1
            return self._inner.redact_text(text)

    counting = CountingRedactor()
    install_log_redaction(counting)

    handler = Capture()
    logger = capture_logger("autorca.boundary.made_once", handler)
    logger.handle(_make_record(msg=f"raw {AWS_KEY}"))

    assert counting.calls == 2, (
        f"المتوقع تنقيتين: واحدة وقت الإنشاء وواحدة بعد ما makeLogRecord رجّع "
        f"المحتوى الخام، حصل {counting.calls}"
    )
    assert_no_secret(handler.text, AWS_KEY)


# ---------------------------------------------------------------------------
# انحدار: السلوك القديم ما اتغيّرش
# ---------------------------------------------------------------------------


def test_root_logger_still_redacted(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        logging.warning("key %s", AWS_KEY)
    finally:
        root.removeHandler(handler)

    assert_no_secret(handler.text, AWS_KEY)


def test_child_logger_propagation_still_redacted(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        logger = capture_logger("autorca.boundary.child.deep", handler, propagate=True)
        logger.warning("token %s", BEARER)
    finally:
        root.removeHandler(handler)

    assert_no_secret(handler.text, "abcdef1234567890xyzABC")


def test_multiple_handlers_get_same_redacted_text(restore_logging, capture_logger):
    install_log_redaction()
    first = Capture()
    second = Capture()
    logger = capture_logger("autorca.boundary.multi", first)
    logger.addHandler(second)

    logger.warning("db %s", PASSWORD_LITERAL)

    assert_no_secret(first.text, "hunter2hunter2")
    assert first.text == second.text


def test_non_secret_message_is_untouched(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.boundary.plain", handler)

    logger.warning("worker finished: 3 incidents, 0 errors")
    logger.warning("progress %d%%", 40)

    assert "worker finished: 3 incidents, 0 errors" in handler.text
    assert "progress 40%" in handler.text
    assert "[REDACTED" not in handler.text


def test_exception_diagnostics_are_preserved(restore_logging, capture_logger):
    install_log_redaction()
    handler = Capture()
    logger = capture_logger("autorca.boundary.diagnostics", handler)

    try:
        raise ValueError("plain failure without secrets")
    except ValueError:
        logger.exception("analysis failed")

    assert "ValueError: plain failure without secrets" in handler.text
    assert "[REDACTED" not in handler.text


def test_filter_does_not_double_redact_marked_records(restore_logging, capture_logger):
    class CountingRedactor:
        def __init__(self) -> None:
            self.calls = 0
            self._inner = default_redactor()

        def redact_text(self, text):
            self.calls += 1
            return self._inner.redact_text(text)

    counting = CountingRedactor()
    install_log_redaction(counting)

    handler = Capture()
    logger = capture_logger("autorca.boundary.filter_once", handler)
    install_log_filter(logger, counting)

    logger.warning("key %s", AWS_KEY)

    assert counting.calls == 1, f"التنقية اتنفذت {counting.calls} مرة بدل مرة"
    assert_no_secret(handler.text, AWS_KEY)
