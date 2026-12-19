# تنقية السجلات: الاستخدام المدعوم والسلوك غير المدعوم

الصفحة دي هي المرجع المكتوب للحد اللي الضمانة بتقف عنده، عشان أي حد يستخدم
تنقية السجلات يعرف إيه المدعوم وإيه اللي بره الضمانة من غير ما يقرأ الكود.
التفاصيل الفنية والحدود الداخلية في docstring الموديول
`redaction/logging_filter.py`، والتسريبات المعروفة الباقية في
`docs/TECHNICAL_DEBT.md` (TD-007).

الحالة الموثّقة هنا: `main` عند `621cac4`، على CPython 3.10.12. كل بند في
قسم «غير مدعوم» اتحقق بمخرج فعلي في 19 ديسمبر 2026، مش مكتوب من قراءة الكود.

## المدعوم

- السجلات اللي بتتعمل بالطريقة العادية: `logger.info/warning/error/exception`،
  من الـroot أو من logger باسم أو متداخل، propagating أو لأ، ومع handler مباشر
  على الـlogger.
- الرسالة النصية، والوسائط اللي بتتنسّق فيها، ونص الاستثناء (`exc_text`)،
  بما فيهم الاستثناء المتسلسل والترايس باك الكامل.
- تعديل السجل بعد إنشائه على سجلاتنا (`RedactionLogRecord`): تغيير `msg` أو
  `args` بيتلقط وقت الصياغة (`getMessage`)، وتغيير `exc_text` بيتلقط في
  الـgetter والـsetter. على سجل جاي من factory تالت التغطية أضيق، والبند 5
  تحت بيوضحها.
- الكتابة على قاموس السجل: مفتاح صريح (`record.__dict__["exc_text"] = ...`)،
  و`update`، و`setdefault`، و`|=`، وده اللي بيغطي `logging.makeLogRecord`.
- الإسناد بالسمة (`record.exc_text = ...`) على `RedactionLogRecord`، وعلى سجل
  من صنف مكتبة تانية عدّى علينا (بنعمله subclass محروس).
- رسالة غير نصية أو حاويات: بتتنقّى بنفس نوعها (dict يفضل dict، bytes يفضل
  bytes)، والحاويات بتتنقّى لأي عمق على `Mapping`/`Sequence`/`Set`.
- حقول `extra`: أي مفتاح مش من حقول `LogRecord` القياسية بيتنقّى وقت الكتابة
  على القاموس، بنفس نوعه.
- السجلات اللي جاية من factory تالت متثبت قبلنا: الرسالة وقت الإنشاء
  بتتنقّى عادي على مسار `logger.info/warning/...`.

الإعداد المدعوم هو `install_log_redaction()` (المصنع) أو
`install_log_filter()` اللي بيثبت المصنع والفلتر مع بعض. المصنع هو الحماية
الفعلية في الإعداد الافتراضي، والفلتر طبقة دفاعية إضافية.

## غير مدعوم

### 1. بصمة الرسالة قابلة للتزوير

البصمة `_autorca_message_snapshot` هي اللي بتخلي `getMessage` تعرف إن `msg`
و`args` اتغيّروا بعد الإنشاء. أي كود بيكتب المفاتيح الداخلية بنفسه (البصمة
كمان، مش الرسالة بس) بيقدر يخلي البصمة تثق في محتوى خام.

```python
import logging
from redaction.logging_filter import install_log_redaction

install_log_redaction()
record = logging.makeLogRecord({
    "name": "app", "levelno": 30, "levelname": "WARNING",
    "pathname": "app.py", "lineno": 1,
    "msg": "token AKIAIOSFODNN7EXAMPLE", "args": (),
    "_autorca_message_snapshot": ("token AKIAIOSFODNN7EXAMPLE", ()),
    "_autorca_redacted": True,
})
print(record.getMessage())
```

النتيجة المقاسة: `token AKIAIOSFODNN7EXAMPLE`، يعني النص الخام من غير تنقية.

الإرشاد: المفاتيح اللي بتبدأ بـ`_autorca_` داخلية للتنقية. أي كود بيكتبها
بنفسه بيخرج بره الضمانة، وده مش سيناريو بيحصل من استخدام `logging` العادي.

### 2. سجل مبني مباشرة بإيد الكود

`logging.LogRecord(...)` ثم `logger.handle(record)` مابيعدّيش على المصنع،
فمابياخدش تنقية وقت الإنشاء.

```python
import io
import logging
from redaction.logging_filter import install_log_filter

stream = io.StringIO()
logger = logging.getLogger("app.direct")
logger.propagate = False
logger.setLevel(logging.DEBUG)
logger.addHandler(logging.StreamHandler(stream))


def emit():
    record = logging.LogRecord(
        "app.direct", logging.WARNING, __file__, 1,
        "token AKIAIOSFODNN7EXAMPLE", (), None,
    )
    logger.handle(record)


emit()
print("بدون فلتر:", stream.getvalue().strip())

install_log_filter(logger)
stream.seek(0)
stream.truncate()
emit()
print("مع الفلتر:", stream.getvalue().strip())
```

النتيجة المقاسة: `بدون فلتر: token AKIAIOSFODNN7EXAMPLE`، و
`مع الفلتر: token [REDACTED:AWS_ACCESS_KEY_ID]`.

الإرشاد: استخدم `logger.warning(...)` بدل بناء السجل بنفسك، أو ثبّت الفلتر
على الـlogger اللي بيعمل `handle`.

### 3. فلتر الـroot لوحده

فلتر الـroot ما بيشوفش سجلات loggers بأسماء، لأن فلاتر الـlogger بتتنفذ على
الـlogger اللي أنشأ السجل بس، وده سلوك `logging` نفسه مش سلوك التنقية.

```python
import io
import logging
from redaction.logging_filter import RedactionLogFilter

root = logging.getLogger()
stream = io.StringIO()
root.addHandler(logging.StreamHandler(stream))
root.setLevel(logging.DEBUG)
root.addFilter(RedactionLogFilter())

logging.getLogger("app.worker").warning("token AKIAIOSFODNN7EXAMPLE")
print(stream.getvalue().strip())
```

النتيجة المقاسة: `token AKIAIOSFODNN7EXAMPLE`، خام.

الإرشاد: ماتعتمدش على فلتر الـroot كحماية وحيدة. ثبّت المصنع
(`install_log_redaction`)، أو استخدم `install_log_filter` اللي بيثبت الاتنين.

### 4. Formatter مخصص بينادي `formatException` بنفسه

`Formatter.formatException(record.exc_info)` بيقرأ `exc_info` مباشرة وبيتخطى
`exc_text` اللي اتنقّى، فبيطبع الترايس باك الخام.

```python
import io
import logging
from redaction.logging_filter import install_log_redaction


class RawFormatter(logging.Formatter):
    def format(self, record):
        if record.exc_info:
            return self.formatException(record.exc_info)
        return super().format(record)


install_log_redaction()
stream = io.StringIO()
logger = logging.getLogger("app.format")
logger.propagate = False
logger.setLevel(logging.DEBUG)
handler = logging.StreamHandler(stream)
handler.setFormatter(RawFormatter())
logger.addHandler(handler)

try:
    raise RuntimeError("token AKIAIOSFODNN7EXAMPLE")
except RuntimeError:
    logger.exception("boom")

print(stream.getvalue().strip())
```

النتيجة المقاسة: ترايس باك كامل آخر سطر فيه
`RuntimeError: token AKIAIOSFODNN7EXAMPLE`، يعني السر ظاهر خام.

الإرشاد: سيب الفورماتير القياسي (بيقرأ `exc_text`)، أو لو محتاج فورماتير
مخصص اقرأ `record.exc_text` بدل ما تنادي `formatException` بنفسك.

### 5. تعديل `msg` أو `args` بعد الإنشاء على سجل من factory تالت

على سجل جاي من factory تالت متثبت قبلنا، الصنف بيترقّى لـsubclass محروس
بيضيف property `exc_text` بس، و`getMessage` بتفضل بتاعة `logging` الأصلية.
يعني الرسالة بتتنقّى وقت الإنشاء، لكن أي تعديل بعد كده على `msg` أو `args`
مابيتلقطش، ومابيتلقطش كمان بالفلتر: الفلتر بيعدّي السجل على طول لما يلاقي
علامة `_autorca_redacted` اللي اتحطت وقت الإنشاء.

```python
import io
import logging
from redaction.logging_filter import install_log_filter


class TheirRecord(logging.LogRecord):
    pass


logging.setLogRecordFactory(lambda *a, **k: TheirRecord(*a, **k))

stream = io.StringIO()
logger = logging.getLogger("app.foreign")
logger.propagate = False
logger.setLevel(logging.DEBUG)
logger.addHandler(logging.StreamHandler(stream))
install_log_filter(logger)

record = logging.makeLogRecord({
    "name": "app.foreign", "levelno": 30, "levelname": "WARNING",
    "pathname": "app.py", "lineno": 1, "msg": "clean", "args": (),
})
print("الصنف:", type(record).__name__)
record.msg = "token AKIAIOSFODNN7EXAMPLE"
logger.handle(record)
print(stream.getvalue().strip())
```

النتيجة المقاسة: `الصنف: RedactedTheirRecord`، وبعدها
`token AKIAIOSFODNN7EXAMPLE` خام، رغم إن الفلتر متثبت على نفس الـlogger.
نفس الحد بيظهر مع `logging.makeLogRecord` على نفس الصنف، لأن `update` اللي
بيعمله بعد المصنع هو نفسه تعديل بعد الإنشاء.

الإرشاد: على سجلات المكتبات التانية، ماتعدّلش `msg` أو `args` بعد الإنشاء،
واملأ الرسالة صح وقت التسجيل. التنقية وقت الإنشاء بتشتغل على مسار
`logger.info/warning/...` عادي.

## إزاي تتحقق بنفسك

كل مقطع فوق مستقل: فيه الـimports والإعداد، وبيتشغّل بالنسخ واللزق من جذر
المستودع (احفظ الملف هناك، أو شغّله بـ`PYTHONPATH` على جذر المستودع). الاختبارات المرتبطة
بالحدود دي موجودة في `tests/test_redaction_logging_boundary.py`،
و`tests/test_redaction_exc_text_dict.py`، و`tests/test_redaction_logging_scope.py`.
