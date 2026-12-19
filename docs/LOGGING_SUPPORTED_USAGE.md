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
- تعديل السجل بعد إنشائه: تغيير `msg` أو `args` بيتلقط وقت الصياغة
  (`getMessage`)، وتغيير `exc_text` بيتلقط في الـgetter والـsetter.
- الكتابة على قاموس السجل: مفتاح صريح (`record.__dict__["exc_text"] = ...`)،
  و`update`، و`setdefault`، و`|=`، وده اللي بيغطي `logging.makeLogRecord`.
- الإسناد بالسمة (`record.exc_text = ...`) على `RedactionLogRecord`، وعلى سجل
  من صنف مكتبة تانية عدّى علينا (بنعمله subclass محروس).
- رسالة غير نصية أو حاويات: بتتنقّى بنفس نوعها (dict يفضل dict، bytes يفضل
  bytes)، والحاويات بتتنقّى لأي عمق على `Mapping`/`Sequence`/`Set`.
- حقول `extra`: أي مفتاح مش من حقول `LogRecord` القياسية بيتنقّى وقت الكتابة
  على القاموس، بنفس نوعه.
- السجلات اللي جاية من factory تالت متثبت قبلنا.

الإعداد المدعوم هو `install_log_redaction()` (المصنع) أو
`install_log_filter()` اللي بيثبت المصنع والفلتر مع بعض. المصنع هو الحماية
الفعلية في الإعداد الافتراضي، والفلتر طبقة دفاعية إضافية.

## غير مدعوم

### 1. بصمة الرسالة قابلة للتزوير

البصمة `_autorca_message_snapshot` هي اللي بتخلي `getMessage` تعرف إن `msg`
و`args` اتغيّروا بعد الإنشاء. أي كود بيكتب المفاتيح الداخلية بنفسه (البصمة
كمان، مش الرسالة بس) بيقدر يخلي البصمة تثق في محتوى خام.

```python
record = logging.makeLogRecord({
    "name": "app", "levelno": 30, "levelname": "WARNING",
    "pathname": "app.py", "lineno": 1,
    "msg": "token AKIAIOSFODNN7EXAMPLE", "args": (),
    "_autorca_message_snapshot": ("token AKIAIOSFODNN7EXAMPLE", ()),
    "_autorca_redacted": True,
})
record.getMessage()
```

النتيجة المقاسة: النص الخام، من غير تنقية.

الإرشاد: المفاتيح اللي بتبدأ بـ`_autorca_` داخلية للتنقية. أي كود بيكتبها
بنفسه بيخرج بره الضمانة، وده مش سيناريو بيحصل من استخدام `logging` العادي.

### 2. سجل مبني مباشرة بإيد الكود

`logging.LogRecord(...)` ثم `logger.handle(record)` مابيعدّيش على المصنع،
فمابياخدش تنقية وقت الإنشاء.

```python
record = logging.LogRecord(
    "app", logging.WARNING, __file__, 1, "token AKIAIOSFODNN7EXAMPLE", (), None
)
logger.handle(record)
```

النتيجة المقاسة: خام لو مفيش فلتر على الـlogger، ومتنقّي
(`token [REDACTED:AWS_ACCESS_KEY_ID]`) لو `install_log_filter(logger)` متثبت
على نفس الـlogger.

الإرشاد: استخدم `logger.warning(...)` بدل بناء السجل بنفسك، أو ثبّت الفلتر
على الـlogger اللي بيعمل `handle`.

### 3. فلتر الـroot لوحده

فلتر الـroot ما بيشوفش سجلات loggers بأسماء، لأن فلاتر الـlogger بتتنفذ على
الـlogger اللي أنشأ السجل بس، وده سلوك `logging` نفسه مش سلوك التنقية.

```python
root.addFilter(RedactionLogFilter())   # فلتر على root بس، من غير المصنع
logging.getLogger("app.worker").warning("token AKIAIOSFODNN7EXAMPLE")
```

النتيجة المقاسة: النص الخام.

الإرشاد: ماتعتمدش على فلتر الـroot كحماية وحيدة. ثبّت المصنع
(`install_log_redaction`)، أو استخدم `install_log_filter` اللي بيثبت الاتنين.

### 4. Formatter مخصص بينادي `formatException` بنفسه

`Formatter.formatException(record.exc_info)` بيقرأ `exc_info` مباشرة وبيتخطى
`exc_text` اللي اتنقّى، فبيطبع الترايس باك الخام.

```python
class RawFormatter(logging.Formatter):
    def format(self, record):
        if record.exc_info:
            return self.formatException(record.exc_info)
        return super().format(record)
```

النتيجة المقاسة: الترايس باك خام، وفيه السر.

الإرشاد: سيب الفورماتير القياسي (بيقرأ `exc_text`)، أو لو محتاج فورماتير
مخصص اقرأ `record.exc_text` بدل ما تنادي `formatException` بنفسك.

## إزاي تتحقق بنفسك

المقاطع فوق مكتوبة كخطوات قابلة للتشغيل بعد `import logging` واستيراد
`install_log_redaction` و`install_log_filter` و`RedactionLogFilter` من
`redaction.logging_filter`. الاختبارات
المرتبطة بالحدود دي موجودة في `tests/test_redaction_logging_boundary.py`،
و`tests/test_redaction_exc_text_dict.py`، و`tests/test_redaction_logging_scope.py`.
