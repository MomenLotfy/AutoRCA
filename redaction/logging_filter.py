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

الحدّين اللي التنقية بتشتغل عليهم (الاتنين مطلوبين، ومش بديلين لبعض):

1) لحظة الإنشاء (الـfactory): بتمسك الرسالة والوسائط ونص الاستثناء قبل أي
   handler، وبتغطي السجلات العادية كلها من أي logger.
2) لحظة الصياغة (RedactionLogRecord.getMessage / exc_text): بتمسك أي تعديل
   يحصل على السجل بعد إنشائه. الحالة العملية: logging.makeLogRecord() بينشئ
   السجل بالـfactory (فيتنقّى) وبعدها بيعمل rv.__dict__.update(d) اللي بيرجّع
   الرسالة الخام زي ما هي — يعني علامة التنقية بتفضل موجودة على سجل محتواه
   خام. عشان كده السجل بيحتفظ ببصمة المحتوى المتنقّي، ولو المحتوى اتغيّر
   بعد الإنشاء بيتنقّى تاني وقت الصياغة، قبل ما يوصل لأي مخرج.

نفس الحد التاني بيغطي كمان السجلات اللي جاية من factory تالت:

- لو الـfactory التالت بيرجّع logging.LogRecord عادي، السجل بيترقّى لـ
  RedactionLogRecord (نفس الحقول، نفس السلوك، بس مع تنقية وقت الصياغة)،
  فبياخد نفس الحماية.
- لو بيرجّع subclass خاص بيه، بنسيب الصنف زي ما هو (عشان مانكسرش سلوك
  المكتبة التانية) وبننقّي نص الاستثناء فورًا على السجل نفسه، فأي Formatter
  قياسي بيقرأ exc_text بيلاقيه متنقّي.

مفيش monkey-patching لأي دالة في مكتبة logging: الخطّاف الوحيد هو
logging.setLogRecordFactory الموثّق، والباقي على السجل نفسه.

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
_MESSAGE_SNAPSHOT = "_autorca_message_snapshot"
_EXC_TEXT_CACHE = "_autorca_exc_text"

_ACTIVE_REDACTOR: Redactor = default_redactor()


def active_redactor() -> Redactor:
    """المحرك اللي خطّاف السجلات بيستخدمه حاليًا."""
    return _ACTIVE_REDACTOR


class RedactionLogRecord(logging.LogRecord):
    """
    LogRecord عادي بالكامل، بفرقين: الرسالة ونص الاستثناء بيتأكدوا متنقّيين
    لحظة الصياغة كمان، مش لحظة الإنشاء بس.

    Formatter بيسأل عن record.exc_text، ولو لقاه موجود بيستخدمه زي ما هو،
    فبنحسبه إحنا من exc_info ونخزّنه متنقّي. أي استثناء متسلسل أو نص طويل
    بيتغطى تلقائيًا لأن traceback.format_exception بيرجّع السلسلة كاملة.

    getMessage بيتحقق إن محتوى السجل هو نفسه اللي اتنقّى وقت الإنشاء (البصمة
    _MESSAGE_SNAPSHOT). لو اتغيّر — زي logging.makeLogRecord اللي بيعمل
    __dict__.update بعد الـfactory — بيتنقّى تاني قبل ما الفورماتير يشوفه.
    """

    __slots__ = ()

    def getMessage(self) -> str:
        if self.__dict__.get(_MESSAGE_SNAPSHOT) != (
            self.__dict__.get("msg"),
            self.__dict__.get("args"),
        ):
            _redact_record(self, _ACTIVE_REDACTOR)
        return logging.LogRecord.getMessage(self)

    @property
    def exc_text(self) -> Optional[str]:
        cached = self.__dict__.get(_EXC_TEXT_CACHE)
        if cached is not None:
            return cached
        exc_info = self.__dict__.get("exc_info")
        if exc_info:
            formatted = "".join(traceback.format_exception(*exc_info))
            cached = _ACTIVE_REDACTOR.redact_text(formatted)
            self.__dict__[_EXC_TEXT_CACHE] = cached
            return cached
        raw = self.__dict__.get("exc_text")
        if isinstance(raw, str):
            cached = _ACTIVE_REDACTOR.redact_text(raw)
            self.__dict__[_EXC_TEXT_CACHE] = cached
            return cached
        return None

    @exc_text.setter
    def exc_text(self, value: Optional[str]) -> None:
        if isinstance(value, str):
            value = _ACTIVE_REDACTOR.redact_text(value)
        self.__dict__[_EXC_TEXT_CACHE] = value


def _promote_record(record: logging.LogRecord) -> logging.LogRecord:
    """
    يرقّي logging.LogRecord عادي لـ RedactionLogRecord.

    الحالة: مكتبة تانية حطّت factory بيرجّع LogRecord عادي قبل تثبيتنا، فالسجل
    بيخرج من غير أي تنقية وقت الصياغة. الترقية بتحافظ على كل الحقول والسلوك
    (نفس الـbase class) وبتضيف الحد التاني بس. أي subclass خاص بمكتبة تانية
    بنسيبه زي ما هو — مش من حقنا نغيّر صنفه.
    """
    if type(record) is logging.LogRecord:
        try:
            record.__class__ = RedactionLogRecord
        except TypeError:
            return record
    return record


def _redact_exc_text(record: logging.LogRecord, redactor: Redactor) -> None:
    """ينقّي نص الاستثناء فورًا على السجل (للسجلات اللي مش من صنفنا)."""
    if isinstance(record, RedactionLogRecord):
        return  # الصنف بيتولى الموضوع وقت الصياغة
    exc_info = record.__dict__.get("exc_info")
    if exc_info:
        if not record.exc_text:
            formatted = "".join(traceback.format_exception(*exc_info))
            record.exc_text = redactor.redact_text(formatted)
        return
    raw = record.__dict__.get("exc_text")
    if isinstance(raw, str):
        record.exc_text = redactor.redact_text(raw)


def _redact_record(record: logging.LogRecord, redactor: Redactor) -> logging.LogRecord:
    """
    ينقّي رسالة السجل ووسائطه، ويعلّم السجل إنه اتنقّى.

    الرسالة بتتنسّق الأول لو فيه وسائط، لأن سر زي Bearer <token> ممكن يتقسم
    بين الرسالة والوسائط ومحدش فيهم لوحده يبان كسر.
    """
    record = _promote_record(record)
    message = record.__dict__.get("msg")
    args: Any = record.__dict__.get("args")
    if isinstance(message, str):
        if args:
            try:
                # getMessage القياسي بالظبط: التنسيق هنا مش تنقية
                formatted = logging.LogRecord.getMessage(record)
            except (TypeError, ValueError):
                formatted = message
            record.msg = redactor.redact_text(formatted)
            record.args = ()
        else:
            record.msg = redactor.redact_text(message)
    elif args:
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
    _redact_exc_text(record, redactor)
    record.__dict__[_MESSAGE_SNAPSHOT] = (record.msg, record.args)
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
