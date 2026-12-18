"""
redaction/logging_filter.py
-----------------------------------------------------------------------------
تنقية السجلات على مستوى السجل نفسه (LogRecord)، مش على مستوى logger واحد.

المشكلة اللي التصميم ده بيحلها: فلتر متعلق بالـroot logger ما بيمسكش السجلات
اللي بتتعمل من logger باسم (logging.getLogger(__name__))، لأن فلاتر الـlogger
بتتنفذ على الـlogger اللي أنشأ السجل بس، وأيضًا ما بتمسكش الـhandlers المتعلقة
بـloggers أبناء. النتيجة إن سر بيتطبع كامل لو اتسجل من logger باسم.

الحل: خطّاف واحد موثّق في مكتبة بايثون (logging.setLogRecordFactory) بينقّي
السجل لحظة إنشائه، قبل ما يوصل لأي logger أو handler أو formatter:

- كل السجلات بتتنقى مرة واحدة بالظبط، من أي logger: root، باسم، أو متداخل.
- الإعدادين propagating وnon-propagating الاتنين متغطيين، لأن التنقية بتحصل
  قبل التوزيع على الـhandlers.
- الـhandlers المتعلقة بـloggers أبناء مغطاة بنفس السبب، وكمان الـhandlers
  اللي بتتضاف بعد التثبيت.
- نص الاستثناء (exc_text) بيتحسب متنقّي أول ما الفورماتير يطلبه، والاستثناءات
  المتسلسلة (chained) داخلة لأنه بيتحسب بـtraceback.format_exception.
- مفيش تكرار معالجة: السجل اللي اتنقّى وقت الإنشاء بيتحط عليه علامة،
  وRedactionLogFilter بيتخطاه. الفلتر بيفضل موجود كطبقة تانية دفاعية
  (وبينقّي أي سجل اتعمل قبل التثبيت أو بـfactory تاني).

الاستخدام:
    from redaction import install_log_filter
    install_log_filter()          # على الـ root logger + خطّاف السجلات

التكلفة: تنقية واحدة لكل سجل. مفيش شبكة، مفيش I/O، ومفيش تغيير في مستويات
التسجيل أو في ترتيب الرسائل.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import logging
import traceback
from typing import Any, Optional

from redaction.redactor import Redactor, default_redactor

_FILTER_MARKER = "_autorca_redaction_filter"
_FACTORY_MARKER = "_autorca_redaction_factory"
_PREVIOUS_FACTORY_ATTR = "_autorca_previous_factory"
_RECORD_MARKER = "_autorca_redacted"

_ACTIVE_REDACTOR: Redactor = default_redactor()


def active_redactor() -> Redactor:
    """المحرك اللي خطّاف السجلات بيستخدمه حاليًا."""
    return _ACTIVE_REDACTOR


class RedactionLogRecord(logging.LogRecord):
    """
    LogRecord عادي بالكامل، بفرق واحد: نص الاستثناء بيتحسب متنقّي.

    Formatter بيسأل عن record.exc_text، ولو لقاه موجود بيستخدمه زي ما هو،
    فبنحسبه إحنا من exc_info ونخزّنه متنقّي. أي استثناء متسلسل أو نص طويل
    بيتغطى تلقائيًا لأن traceback.format_exception بيرجّع السلسلة كاملة.
    """

    __slots__ = ()

    @property
    def exc_text(self) -> Optional[str]:
        cached = self.__dict__.get("_autorca_exc_text")
        if cached is not None:
            return cached
        exc_info = self.__dict__.get("exc_info")
        if not exc_info:
            return None
        formatted = "".join(traceback.format_exception(*exc_info))
        cached = _ACTIVE_REDACTOR.redact_text(formatted)
        self.__dict__["_autorca_exc_text"] = cached
        return cached

    @exc_text.setter
    def exc_text(self, value: Optional[str]) -> None:
        self.__dict__["_autorca_exc_text"] = value


def _redact_record(record: logging.LogRecord, redactor: Redactor) -> logging.LogRecord:
    """
    ينقّي رسالة السجل ووسائطه، ويعلّم السجل إنه اتنقّى.

    الرسالة بتتنسّق الأول لو فيه وسائط، لأن سر زي Bearer <token> ممكن يتقسم
    بين الرسالة والوسائط ومحدش فيهم لوحده يبان كسر.
    """
    message = record.msg
    if isinstance(message, str):
        if record.args:
            try:
                formatted = record.getMessage()
            except (TypeError, ValueError):
                formatted = message
            record.msg = redactor.redact_text(formatted)
            record.args = ()
        else:
            record.msg = redactor.redact_text(message)
    elif record.args:
        args: Any = record.args
        if isinstance(args, dict):
            record.args = {
                key: (redactor.redact_text(value) if isinstance(value, str) else value)
                for key, value in args.items()
            }
        elif isinstance(args, tuple):
            record.args = tuple(
                redactor.redact_text(value) if isinstance(value, str) else value
                for value in args
            )
        elif isinstance(args, str):
            record.args = redactor.redact_text(args)
    setattr(record, _RECORD_MARKER, True)
    return record


def _build_factory(previous):
    def factory(*args, **kwargs):
        if previous is logging.LogRecord:
            record = RedactionLogRecord(*args, **kwargs)
        else:
            record = previous(*args, **kwargs)
        return _redact_record(record, _ACTIVE_REDACTOR)

    setattr(factory, _FACTORY_MARKER, True)
    setattr(factory, _PREVIOUS_FACTORY_ATTR, previous)
    return factory


def install_log_redaction(redactor: Optional[Redactor] = None):
    """
    يثبت خطّاف تنقية السجلات عالميًا مرة واحدة، ويرجّع الـfactory اللي كان قبله.

    لو الخطّاف متثبت خلاص، بيرجع الحالي من غير تثبيت تاني (idempotent).
    """
    global _ACTIVE_REDACTOR
    if redactor is not None:
        _ACTIVE_REDACTOR = redactor
    current = logging.getLogRecordFactory()
    if getattr(current, _FACTORY_MARKER, False):
        return current
    logging.setLogRecordFactory(_build_factory(current))
    return current


def uninstall_log_redaction(factory=None):
    """
    يرجّع الـfactory الأصلي (للاستخدام في الاختبارات أو في إعدادات خاصة).

    بيرجع الـfactory اللي كان متثبت، أو الحالي لو مفيش خطّاف أصلاً.
    """
    global _ACTIVE_REDACTOR
    current = logging.getLogRecordFactory()
    if not getattr(current, _FACTORY_MARKER, False):
        return current
    previous = factory or getattr(current, _PREVIOUS_FACTORY_ATTR, None)
    logging.setLogRecordFactory(previous if previous is not None else logging.LogRecord)
    _ACTIVE_REDACTOR = default_redactor()
    return current


class RedactionLogFilter(logging.Filter):
    """
    طبقة تنقية دفاعية على مستوى الـlogger.

    السجلات اللي اتنقّت وقت الإنشاء بتتخطى (علامة _autorca_redacted)،
    وأي سجل تاني بيتنقّي هنا — وده بيغطي السجلات اللي اتعملت قبل التثبيت
    أو اللي جاية من factory تاني.
    """

    def __init__(self, redactor: Optional[Redactor] = None) -> None:
        super().__init__()
        self._redactor = redactor or default_redactor()
        setattr(self, _FILTER_MARKER, True)

    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, _RECORD_MARKER, False):
            return True
        _redact_record(record, self._redactor)
        if record.exc_info and not record.exc_text:
            formatted = "".join(traceback.format_exception(*record.exc_info))
            record.exc_text = self._redactor.redact_text(formatted)
        return True


def install_log_filter(
    logger: Optional[logging.Logger] = None, redactor: Optional[Redactor] = None
) -> RedactionLogFilter:
    """
    يثبت تنقية السجلات على الـlogger المطلوب (أو الـroot) مرة واحدة فقط،
    وكمان بيثبت خطّاف السجلات اللي بيغطي كل الـloggers والـhandlers.
    """
    target = logger or logging.getLogger()
    install_log_redaction(redactor)
    for existing in target.filters:
        if getattr(existing, _FILTER_MARKER, False):
            return existing  # type: ignore[return-value]
    log_filter = RedactionLogFilter(redactor)
    target.addFilter(log_filter)
    return log_filter
