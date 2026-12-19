"""
redaction/logging_filter.py
-----------------------------------------------------------------------------
تنقية السجلات على مستوى السجل نفسه (LogRecord)، مش على مستوى logger واحد.

المشكلة اللي التصميم ده بيحلها: فلتر متعلق بالـroot logger ما بيمسكش السجلات
اللي بتتعمل من logger باسم (logging.getLogger(__name__))، لأن فلاتر الـlogger
بتتنفذ على الـlogger اللي أنشأ السجل بس، وأيضًا ما بتمسكش الـhandlers المتعلقة
بـloggers أبناء.

الحل: خطّاف واحد موثّق في مكتبة بايثون (logging.setLogRecordFactory) بينقّي
السجل لحظة إنشائه، قبل ما يوصل لأي logger أو handler أو formatter، وحد تاني
على السجل نفسه بيغطي التعديل اللي بيحصل بعد الإنشاء.

المضمون (ومتحقق منه باختبارات):
- السجلات اللي بتتعمل بالطريقة العادية: logger.info/warning/error/exception،
  من root أو من logger باسم أو متداخل، propagating أو لأ.
- الرسالة لما تكون نص، ولو فيه وسائط بتتنسّق الأول وبعدين بتتنقّى، عشان سر
  ممكن يتقسم بين الرسالة والوسائط ومحدش فيهم لوحده يبان كسر.
- الوسائط النصية، ونص الاستثناء (exc_text): استثناء واحد، متسلسل، وترايس باك
  كامل، لأن الحساب بـtraceback.format_exception.
- السجلات اللي بتتعدّل بعد إنشائها: تغيير msg أو args بيتلقط وقت الصياغة
  (RedactionLogRecord.getMessage)، وتغيير نص الاستثناء بيتلقط في getter/setter
  بتاع exc_text. الحالة العملية: logging.makeLogRecord بيعمل rv.__dict__.update
  بعد الـfactory ويرجّع المحتوى الخام، فالبصمة بتكشف ده والتنقية بتتنفذ تاني.
- قاموس السجل نفسه، على المسارات دي بالظبط: الكتابة على مفتاح صريح
  (record.__dict__["exc_text"] = value)، وupdate، وsetdefault، و|= على
  القاموس (_RedactingRecordDict). دي اللي بتغطي makeLogRecord اللي بيكتب
  القاموس بعد الـfactory، وextra فيه مفتاح exc_text. القيم النصية والـbytes
  والـbytearray بتتنقّى وترجع بنوعها.
- الإسناد بالسمة (record.exc_text = value) على RedactionLogRecord، وعلى سجل
  من صنف مكتبة تانية عدّى علينا (بنعمله subclass محروس بيضيف property).
- السجلات اللي جاية من factory تالت متثبت قبلنا.

غير المضمون (كل بند هنا متحقق منه بمخرج فعلي، ومكتوب عشان ما يتحسبش ضمانة):
- رسالة غير نصية: dict وlist وtuple وset وbytes وbytearray بتتنقّى بنفس النوع
  (dict يفضل dict، bytes يفضل bytes)، والحاويات المتداخلة لأي عمق بتتنقّى،
  وsubclasses زي OrderedDict بترجع بنوعها، والنص المنسّق النهائي بيتنقّى كمان
  في getMessage كخط دفاع أخير. أي كائن تاني (صنف مخصص، Decimal، كائن ORM)
  بيتساب زي ما هو في القاموس، واللي بيتنقّى هو نصه المنسّق في getMessage.
- حقول extra: أي مفتاح مش من حقول LogRecord القياسية بيتنقّى وقت الكتابة على
  القاموس، بنفس نوعه (str/bytes/bytearray/dict/list/tuple/set وsubclasses).
  القيمة اللي نوعها كائن مخصص بتتساب زي ما هي في القاموس، ففورماتير بيقرأها
  بـ%(key)s بيطبع str(الكائن) زي ما هو.
- مجموعة الحقول القياسية اللي بتتخطى التنقية = الحقول اللي logging نفسه
  بيرفضها لو جت في extra على الإصدار الشغّال (probe من LogRecord) + message
  وasctime. الخاصية دي متحقَّق منها باختبار، مش مفترضة: أي مفتاح فيها بيطلع
  KeyError من makeRecord.
- قراءة __dict__ لمفاتيح غير exc_text: msg وargs اللي بيتغيّروا بعد الإنشاء
  بيتنقّوا وقت الصياغة (getMessage)، مش وقت الكتابة على القاموس، فنسخة __dict__
  ممكن تشيل msg خام لو حد كتبه بعد الإنشاء وقرأ القاموس قبل أي تنسيق.
- الكتابة على مستوى C في القاموس: أي مسار بيستخدم PyDict_SetItem مباشرة
  (زي object.__setattr__ على صنف مابيعرّفش property) بيتخطى __setitem__ بتاع
  Python. عشان كده الإسناد بالسمة على سجل مكتبة تانية بيتغطى بالصنف المحروس،
  مش بالقاموس.
- سجل مكتبة تانية اتعمل واتكتب عليه قبل ما يعدّي على الـfactory أو على فلتر
  مثبت: مابنشوفهوش أصلاً، فمابيتغطاش. الاختبار
  test_record_never_passing_through_auto_rca_is_outside_the_guard بيثبت الحد ده.
- سجل مبني بإيد الكود (logging.LogRecord(...) ثم logger.handle): مابيعدّيش على
  الـfactory، فمابياخدش تنقية وقت الإنشاء. الفلتر المتثبت على الـlogger بيمسكه.
- Formatter مخصص بينادي formatException(record.exc_info) بنفسه: بيتخطى
  exc_text، فبيطبع الترايس باك الخام.
- LogRecordFactory تاني بيتثبت بعدنا: بياخد الخانة الوحيدة في logging ويلغي
  التنقية وقت الإنشاء، ووقت الصياغة كمان لو رجّع logging.LogRecord عادي.
- السجلات اللي بتتكتب قبل تنفيذ install_log_filter.

تغيير في صنف السجل (لازم يتعرف قبل الترقية):
- السجلات العادية بقت من صنف RedactionLogRecord، subclass من logging.LogRecord،
  والسجلات اللي جاية من factory تالت بترقّى للصنف ده لو كانت logging.LogRecord
  عادي.
- سجلات الـsubclass الخاصة بمكتبة تانية بترقّى لـsubclass محروس بيضيف property
  exc_text (Redacted<ClassName>). الوراثة والحقول والدوال بتاعت المكتبة بتفضل،
  وisinstance لسه True، لكن type(record) is Vendor بقت False، والـpickle بيرجع
  نسخة من الصنف الأصلي بالحالة المتنقّية.
- الصنف بيغيّر getMessage وexc_text (بقى property)، فمفتاح exc_text مابقاش
  موجود في vars(record). أي تكامل بيقارن type(record) is logging.LogRecord، أو
  بيقرأ __dict__["exc_text"]، أو بيعتمد على صنف سجل مخصص، لازم يراجع سلوكه.

الفلتر RedactionLogFilter طبقة إضافية على logger معيّن (root أو غيره)، ومش
بديل عن الـfactory: فلتر الـroot ما بيشوفش السجلات اللي جاية من loggers بأسماء،
لأن stdlib بينفّذ فلاتر الـlogger اللي استقبل السجل بس.

مفيش monkey-patching لأي دالة في مكتبة logging: الخطّاف الوحيد هو
logging.setLogRecordFactory الموثّق، والباقي على السجل نفسه.

الاستخدام:
    from redaction import install_log_filter
    install_log_filter()          # على الـ root logger + خطّاف السجلات

التكلفة: تنقية واحدة لكل سجل، وكل كتابة صريحة على قاموس السجل بتعدّي على فحص
مفتاح واحد. القياس: 20 ألف سجل، أفضل زمن من 5 تشغيلات، سجل عادي ورسالة استثناء،
على x86_64 بـCPython 3.11. الفرق عن الإصدار اللي قبل الحد ده بين +0.3 و+1.0
ميكروثانية لكل سجل (حوالي 3% إلى 12% حسب التشغيل والجهاز)، لأن الرقم بيتأثر
بالحمل وبإصدار بايثون. مفيش شبكة، مفيش I/O، ومفيش تغيير في مستويات التسجيل أو
في ترتيب الرسائل.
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


def _clean_value(value, seen: Optional[set] = None):
    """
    ينقّي قيمة ويحافظ على نوعها.

    النص هو الحالة العادية. bytes/bytearray بيتفكّوا، يتنقّوا، ويرجعوا زي ما
    كانوا، عشان قيمة bytes خام ماتعدّيش من غير تنقية.

    الحاويات (dict/list/tuple/set/frozenset) وsubclasses بتاعتها زي
    OrderedDict بتتبني من جديد بنفس النوع بعد تنقية المفاتيح والقيم. مفيش حد
    للعمق: الحاويات المتداخلة لأي مستوى بتتنقّى، والحماية من المراجع الدائرية
    (حاوية جواها نفسها) بـseen على مستوى الهوية، فمفيش recursion لا نهائي.
    لو إعادة بناء subclass فشلت، بترجع حاوية مدمجة متنقّية (dict/list) بدل
    القيمة الخام، عشان السر مايفضلش في المخرج.

    أي نوع تاني (كائن مخصص) بيرجع زي ما هو — مفيش تحويل نوع صامت.
    """
    if isinstance(value, str):
        return _ACTIVE_REDACTOR.redact_text(value)
    if isinstance(value, bytes):
        return _ACTIVE_REDACTOR.redact_text(value.decode("utf-8", "replace")).encode("utf-8")
    if isinstance(value, bytearray):
        decoded = bytes(value).decode("utf-8", "replace")
        return bytearray(_ACTIVE_REDACTOR.redact_text(decoded).encode("utf-8"))

    if isinstance(value, dict):
        if seen is None:
            seen = set()
        if id(value) in seen:
            return value
        seen.add(id(value))
        try:
            cleaned = {
                _clean_value(key, seen): _clean_value(item, seen)
                for key, item in value.items()
            }
        finally:
            seen.discard(id(value))
        if type(value) is dict:
            return cleaned
        try:
            rebuilt = value.copy()
            rebuilt.clear()
            rebuilt.update(cleaned)
            return rebuilt
        except Exception:
            return cleaned

    if isinstance(value, (list, tuple, set, frozenset)):
        if seen is None:
            seen = set()
        if id(value) in seen:
            return value
        seen.add(id(value))
        try:
            cleaned_items = [_clean_value(item, seen) for item in value]
        finally:
            seen.discard(id(value))
        if type(value) is list:
            return cleaned_items
        if type(value) is tuple:
            return tuple(cleaned_items)
        if type(value) is set:
            return set(cleaned_items)
        if type(value) is frozenset:
            return frozenset(cleaned_items)
        try:
            rebuilt = value.copy()
            rebuilt.clear()
            rebuilt.extend(cleaned_items)
            return rebuilt
        except Exception:
            return cleaned_items

    return value


def _clean_exc_text_value(value):
    """ينقّي قيمة exc_text ويحافظ على نوعها (بند قديم، بقى بيستخدم _clean_value)."""
    return _clean_value(value)


def _exc_text_get(record) -> Optional[str]:
    """نص الاستثناء المتنقّي: من exc_info لو موجود، وإلا من القيمة المخزّنة."""
    cached = record.__dict__.get(_EXC_TEXT_CACHE)
    if cached is not None:
        return cached
    exc_info = record.__dict__.get("exc_info")
    if exc_info:
        formatted = "".join(traceback.format_exception(*exc_info))
        cached = _ACTIVE_REDACTOR.redact_text(formatted)
        record.__dict__[_EXC_TEXT_CACHE] = cached
        return cached
    raw = record.__dict__.get("exc_text")
    if isinstance(raw, str):
        cached = _ACTIVE_REDACTOR.redact_text(raw)
        record.__dict__[_EXC_TEXT_CACHE] = cached
        return cached
    return None


def _exc_text_set(record, value) -> None:
    record.__dict__[_EXC_TEXT_CACHE] = _clean_exc_text_value(value)


def _standard_record_keys() -> frozenset:
    """
    الحقول اللي logging نفسه بيرفضها لو جت في extra.

    الخاصية اللي المجموعة دي بتعتمد عليها: كل مفتاح فيها لازم يكون مفتاحًا
    بيرفضه logging.Logger.makeRecord لما ييجي في extra (KeyError). لو مفتاح
    دخل المجموعة وهو مش من الحقول القياسية على إصدار بايثون معيّن، فالسجل
    بيقبله كـextra وإحنا بنسيبه خام — وده بالظبط ثغرة taskName على 3.10/3.11.

    عشان كده المجموعة بتتحسب من الحقول الفعلية للسجل على الإصدار الحالي
    (probe) زائد الحقلين اللي makeRecord بيرفضهم صريحًا (message وasctime)،
    ومفيش أي مفتاح بيتضاف بالإيد. الخاصية نفسها متحقَّق منها في
    tests/test_redaction_logging_nonstr_extra.py::test_standard_keys_are_exactly_what_logging_refuses_in_extra.
    """
    probe = logging.LogRecord("", 0, "", 0, "", (), None)
    keys = set(probe.__dict__)
    keys.update({"message", "asctime"})
    return frozenset(keys)


_STANDARD_RECORD_KEYS = _standard_record_keys()

_INTERNAL_RECORD_KEYS = frozenset(
    {_RECORD_MARKER, _MESSAGE_SNAPSHOT, _EXC_TEXT_CACHE}
)


class _RedactingRecordDict(dict):
    """
    قاموس السجل نفسه، بينقّي exc_text لحظة الكتابة.

    السبب: logging.makeLogRecord() بينشئ السجل بالـfactory (فيتنقّى) وبعدها
    بيعمل rv.__dict__.update(d). التحديث ده بيكتب مباشرة في قاموس السجل، فلو
    الحد ده مش موجود بيرجّع نص الترايس باك الخام لمكانه — حتى لو record.exc_text
    (بالسمة) بيرجّع المتنقّي. أي consumer بيقرأ vars(record) أو بيعيد بناء السجل
    من القاموس (JSON formatter، QueueHandler) كان بيشوف الخام.

    الحل: الكتابة نفسها بتتنقّى، فالقاموس ما بيشيلش نص خام من الأصل. أي مفتاح
    تاني بيعدّي زي ما هو؛ التنقية على exc_text بس، لأن msg وargs ليهم بصمتهم.
    """

    __slots__ = ()

    @staticmethod
    def _clean(key, value):
        # الحالة الشائعة (حقول السجل القياسية) بتبقى بحث واحد في set.
        if key in _STANDARD_RECORD_KEYS:
            return _clean_exc_text_value(value) if key == "exc_text" else value
        if key in _INTERNAL_RECORD_KEYS:
            return value
        # أي مفتاح تاني جاء من extra (أو كتابة صريحة على القاموس)، وقيمته
        # ممكن تكون سر. التنقية بتحافظ على النوع.
        return _clean_value(value)

    def __setitem__(self, key, value):
        super().__setitem__(key, self._clean(key, value))

    def update(self, *args, **kwargs):
        for key, value in dict(*args, **kwargs).items():
            self[key] = value

    def setdefault(self, key, default=None):
        if key not in self:
            self[key] = default
        return self[key]

    def __ior__(self, other):
        self.update(other)
        return self


def _guard_record_dict(record: logging.LogRecord) -> logging.LogRecord:
    """
    يخلّي قاموس السجل من صنف _RedactingRecordDict.

    لو السجل عنده قاموس عادي، بيتعمل قاموس جديد وبيتنقل المحتوى بند بند عشان
    أي exc_text خام موجود أصلاً يتنقّى وقت النقل. سجل بـ__slots__ بدون قاموس
    بيتساب زي ما هو.
    """
    current = getattr(record, "__dict__", None)
    if current is None or isinstance(current, _RedactingRecordDict):
        return record
    guarded = _RedactingRecordDict()
    try:
        guarded.update(current)
        record.__dict__ = guarded
    except (AttributeError, TypeError):
        return record
    return record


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

    getMessage بيتحقق إن msg وargs هما نفس اللي اتنقّوا وقت الإنشاء (البصمة
    _MESSAGE_SNAPSHOT). لو اتغيّروا — زي logging.makeLogRecord اللي بيعمل
    __dict__.update بعد الـfactory — بيتنقّوا تاني قبل ما الفورماتير يشوفهم.
    التغطية دي على msg وargs وexc_text، وعلى كتابات القاموس الصريحة والإسناد
    بالسمة على exc_text؛ قراءة __dict__ لمفاتيح تانية مش مغطاة.
    """

    __slots__ = ()

    def __init__(self, *args, **kwargs) -> None:
        # قاموس السجل من البداية، عشان السجلات العادية ماتدفعش تكلفة نسخ القاموس
        self.__dict__ = _RedactingRecordDict()
        super().__init__(*args, **kwargs)

    def getMessage(self) -> str:
        if self.__dict__.get(_MESSAGE_SNAPSHOT) != (
            self.__dict__.get("msg"),
            self.__dict__.get("args"),
        ):
            _redact_record(self, _ACTIVE_REDACTOR)
        rendered = logging.LogRecord.getMessage(self)
        if isinstance(self.__dict__.get("msg"), str) and not self.__dict__.get("args"):
            # الرسالة النصية اتنقّت وقت الإنشاء ووسائطها اتفكّت فيها.
            return rendered
        # رسالة غير نصية أو وسائط لسه موجودة: النص المنسّق بيتنقّى كخط دفاع
        # أخير، وده بيغطي الكائنات المخصصة اللي القاموس بيسيبها بنوعها.
        return _ACTIVE_REDACTOR.redact_text(rendered)

    exc_text = property(_exc_text_get, _exc_text_set)


_GUARDED_RECORD_CLASSES: dict = {}


def _rebuild_guarded_record(base, state):
    """إعادة بناء سجل مكتبة تانية عند فك الـpickle، بدون الصنف المحروس."""
    record = base.__new__(base)
    record.__dict__.update(state)
    return record


def _guarded_record_class(base: type) -> type:
    """
    صنف فرعي محروس لسجل مكتبة تانية.

    السبب: الإسناد بالسمة (record.exc_text = ...) على صنف مابيعرّفش property
    بيكتب في قاموس السجل على مستوى C (PyDict_SetItem)، وده بيتخطى __setitem__
    بتاع _RedactingRecordDict. الحل الوحيد اللي بيمسك الإسناد بالسمة هو data
    descriptor على الصنف، فبنعمل subclass بيضيف property exc_text.

    الصنف الأصلي بيفضل في سلسلة الوراثة، فـisinstance(record, Vendor) لسه True،
    وكل الدوال والحقول بتاعته زي ما هي. اللي بيتغيّر: type(record) is Vendor
    بقت False، والـpickle بيرجع نسخة من الصنف الأصلي (__reduce__ تحت) عشان
    تفضل قابلة للنقل بين العمليات.
    """
    cls = _GUARDED_RECORD_CLASSES.get(base)
    if cls is not None:
        return cls
    name = "Redacted" + base.__name__
    try:
        cls = type(
            name,
            (base,),
            {
                "exc_text": property(_exc_text_get, _exc_text_set),
                "__slots__": (),
                "__reduce__": lambda self: (_rebuild_guarded_record, (base, dict(self.__dict__))),
            },
        )
    except TypeError:
        return base
    cls.__module__ = __name__
    cls.__qualname__ = name
    _GUARDED_RECORD_CLASSES[base] = cls
    return cls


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
    if isinstance(record, RedactionLogRecord):
        return record
    guarded = _guarded_record_class(type(record))
    if guarded is not type(record):
        try:
            record.__class__ = guarded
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
    record = _guard_record_dict(record)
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
    else:
        # رسالة غير نصية (dict/bytes/bytearray/حاوية): بتتنقّى بنفس نوعها،
        # فالفورماتير بيشوف نفس النوع اللي الكاتب بعته.
        cleaned_message = _clean_value(message)
        if cleaned_message is not message:
            record.msg = cleaned_message
        if args:
            if isinstance(args, dict):
                record.args = {
                    key: _clean_value(value) for key, value in args.items()
                }
            elif isinstance(args, tuple):
                record.args = tuple(_clean_value(value) for value in args)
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
