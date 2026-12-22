# AutoRCA — Evidence-Based Root Cause Analysis Engine

نظام تحليل جذري لأعطال CI/CD مبني على مبدأ واحد: **الـ LLM لا يختار السبب
الجذري — هو فقط يشرحه.**

```
Raw Inputs → Observations → Evidence → Rule Engine → Hypotheses
   → Decision Rules → Selected Root Cause → LLM → Explanation + Fix + PR
```

## التشغيل

```bash
pip install -r requirements.txt
pytest tests/ -v
```

87 اختبار يمرّون بنجاح، مقسّمين لتسع طبقات:
- `test_rules_config.py` (10): تحقق Fail Fast من كل خلل بنيوي محتمل في
  rules.config.json — مكان واحد فقط يكتشف كل هذه الأخطاء.
- `test_smoke.py` (14): سيناريوهات end-to-end + اختبارات regression،
  بما فيها اختبار order-independence لبَق حقيقي اتصحح (راجع Bug الرابع
  في TECHNICAL_DEBT.md).
- `test_rca_request_builder.py` (3): بناء RCARequest + severity_policy الفعلي.
- `test_schema_validation.py` (13): تحقق آلي عبر `jsonschema` أن كل مخرج
  فعلي يطابق `schemas/*.json` حرفيًا.
- `test_final_rca_validator.py` (9): تحقق أن الـ LLM لم يخالف القرار الحتمي.
- `test_collectors_and_cli.py` (11): تشغيل GitCollector/FileCollector/CLI
  فعليًا على git repository حقيقي (مبني داخل الاختبار نفسه بـ commit
  حقيقي)، وليس على نصوص مصطنعة.
- `test_llm_integration.py` (5): التحقق من عزل RCARequest، وسياسة الـ prompt،
  ومرور FinalRCAValidator، والفشل الصريح عند تعطل مزود الـ LLM أو غياب
  credentials.
- `test_confidence_and_dedup.py` (10): منع تكرار نفس الدليل من مصدرين، سقف
  أوزان التعزيز (الثقة لا تصل إلى 1.0 من حادثة واحدة)، وزن CR005، ورفض
  الإعدادات التي تنقصها أوزان في وقت التحميل.
- `test_web_security.py` (10): التوكن الإلزامي، حد الطلبات، رفض المسارات
  خارج الجذور المسموحة، ورؤوس الحماية، ورفض الاستماع للعالم بلا حماية.

راجع `docs/TECHNICAL_DEBT.md` لتوثيق كل خطأ حقيقي تم اكتشافه وتصحيحه
أثناء التطوير الفعلي.

ملاحظتان على حساب الترجيح بعد الإصلاحات:
- **تجميع الأدلة المتطابقة:** نفس العطل في نفس الملف ونفس السطر بنفس
  البيانات يُحسب دليلًا واحدًا، حتى لو وصل من أكثر من مصدر
  (`evidence/evidence_builder.py`).
- **سقف التعزيز:** مجموع أوزان الأدلة الإضافية للفرضية الواحدة محدود بـ
  `corroboration_rules.max_total_additional_weight` في `rules.config.json`،
  فلا تصل الثقة إلى 1.0 من حادثة واحدة. و`RulesConfig` يرفض أي إعداد فيه
  قاعدة تصنيف قادرة على إنتاج أدلة إضافية بلا وزن في الجدول.

## تشغيل CLI على حادثة حقيقية

```bash
python3 -m cli.main analyze \
  --repo /path/to/real/git/repo \
  --environment production \
  --traceback /path/to/real/traceback.txt \
  [--allow-root /another/dir ...] [--max-file-bytes N] [--print-roots] \
  [--commit <sha>] [--docker-log ...] [--ci-log ...] [--full-name org/repo]
```

من Sprint 5: الجذر المسموح افتراضيًا هو `--repo` نفسه، وأي ملف برّه يُرفض
برسالة موحدة. `--allow-root` (قابل للتكرار) يوسّع النطاق، و`--max-file-bytes`
يحدد سقف القراءة (الافتراضي 8 MB، والسقف الصلب 64 MB، و`AUTORCA_MAX_FILE_BYTES`
بينهما)، و`--print-roots` يطبع الجذور ويخرج. التفاصيل في
`docs/SECURITY_FILE_ACCESS.md`.

الفرق عن `demo_run.py`: البيانات هنا بتيجي من git diff حقيقي (subprocess
على repo حقيقي) وملفات log حقيقية على القرص — مش نصوص مكتوبة يدويًا في
الكود. النطاق الحالي محدود لـ Git محلي + ملفات محلية فقط؛ الاتصال الحي
بـ GitHub Actions API / Docker daemon / Kubernetes مسجّل في
`docs/TECHNICAL_DEBT.md` كخطوة تالية واضحة.

## واجهة الويب

```bash
python3 web_app.py            # http://127.0.0.1:5000
```

الواجهة تقرأ نفس المصادر الحقيقية (مسار مستودع Git محلي + ملفات لوج) وترجع
القرار الحتمي كاملًا حتى لو لم يكن هناك مفتاح موديل: في هذه الحالة يظهر قسم
الشرح كـ "غير متاح" مع السبب، ولا يُفقد القرار.

| متغير البيئة | الافتراضي | المعنى |
|---|---|---|
| `AUTORCA_WEB_HOST` | `127.0.0.1` | عنوان الاستماع. أي عنوان غير محلي يتطلب توكن وقائمة جذور. |
| `AUTORCA_WEB_TOKEN` | غير مضبوط | عند ضبطه، كل طلب إلى `/api/analyze` يتطلب `Authorization: Bearer <token>` أو `X-AutoRCA-Token`. |
| `AUTORCA_ALLOWED_ROOTS` | غير مضبوط | قائمة مجلدات مفصولة بـ `:`؛ أي مسار خارجها يُرفض. إلزامية عند الاستماع على عنوان غير محلي. |
| `AUTORCA_RATE_LIMIT` | `10` | أقصى عدد طلبات تحليل لكل عميل داخل النافذة. |
| `AUTORCA_RATE_WINDOW_SECONDS` | `60` | طول النافذة الزمنية بالثواني. |

الخادم يرفض البدء على عنوان غير محلي بدون `AUTORCA_WEB_TOKEN` و`AUTORCA_ALLOWED_ROOTS`،
لأن نقطة التحليل تقرأ ملفات من القرص ويمكن أن تُنفق استدعاءً مدفوعًا لمزود الموديل.

من Sprint 5 أصبح **التوكن والجذور إلزاميين دائمًا**، حتى على loopback. عند عدم
ضبط `AUTORCA_WEB_TOKEN` يُولَّد توكن ويُكتب في ملف 0600، ويُطبع **مسار الملف
فقط** (القيمة لا تُطبع ولا تُسجَّل). المصادر بالترتيب: `AUTORCA_WEB_TOKEN`، ثم
`AUTORCA_WEB_TOKEN_FILE`، ثم `$XDG_RUNTIME_DIR/autorca/web.token` أو
`~/.config/autorca/web.token`. افتح الصفحة كـ`http://127.0.0.1:5000/#t=<token>`
لتسجيل الدخول بدون كتابة التوكن. المسارات تبقى **مطلقة** كما هي، وتُحل من
الجذور المسموحة فقط.

## طبقة شرح LLM (Phase 1)

القرار لا يزال حتميًا بالكامل. عند استخدام الخيار `--llm` يصبح التدفق:

```
Real Git/files → AnalysisPipeline → RCARequest → LLM
                                            → FinalRCA schema
                                            → FinalRCAValidator → JSON result
```

الـ LLM يستقبل فقط `RCARequest` المقصوص والمبني بواسطة
`RCARequestBuilder`، ولا يستقبل مصادر الحادث الخام كوسائط منفصلة. ولا يوجد
fallback إلى Fake أو نتيجة ثابتة في مسار التشغيل الحقيقي.

شغّل المسار الحقيقي بعد ضبط الإعدادات في البيئة (لا تضع المفتاح في Git):

```bash
export AUTORCA_LLM_PROVIDER=openai-compatible
export AUTORCA_LLM_MODEL=<model-name>
export AUTORCA_LLM_API_KEY=<secret>
python3 -m cli.main analyze \
  --repo /path/to/real/git/repo \
  --environment production \
  --traceback /path/to/real/traceback.txt \
  --llm
```

يدعم `AUTORCA_LLM_BASE_URL` بوابات OpenAI-compatible، وقيمته الافتراضية
`https://api.openai.com/v1`. عند غياب المفتاح أو النموذج يفشل الأمر بوضوح.
الاختبارات تستخدم `FakeLLMClient` داخل `tests/` فقط ولا تحتاج إنترنت أو API.

## السيناريوهات الحقيقية (Phase 3)

ينشئ هذا الأمر ثلاثة incidents مؤقتة من مصادر حقيقية ثم يشغّل عليها
`GitCollector` و`FileCollector` والـ pipeline:

```bash
python3 real_scenarios.py
```

السيناريوهات هي: commit حقيقي يحذف `PORT` مع traceback ناتج من تشغيل Python،
استيراد package غير موجودة مع `ModuleNotFoundError` حقيقي، وعملية server ثانية
تحاول استخدام منفذ محجوز وتحصل على `Address already in use`. يطبع التقرير
commit SHA الحقيقي والملف والـ command المستخدم. بدون `--llm` تكون نتيجة LLM
موسومة حرفيًا `NOT VERIFIED` ولا تُستخدم نتيجة بديلة.

لتشغيل المسار الكامل مع مزود LLM حقيقي:

```bash
python3 real_scenarios.py --llm
```

إذا لم تكن credentials مهيأة، يفشل الأمر بوضوح ولا يدّعي اكتمال التحقق.

## الاستخدام البرمجي

```python
from pipeline import AnalysisPipeline, PipelineInput

pipeline = AnalysisPipeline.from_config_files(
    rules_config_path="rules/rules.config.json",
    taxonomy_path="taxonomy/taxonomy.yaml",
)

result = pipeline.run(
    PipelineInput(
        analysis_id="AR20260716-001",
        sources={
            "traceback": open("traceback.txt").read(),
            "git_diff": open("diff.patch").read(),
        },
    )
)

print(result.selected)          # Hypothesis المختارة أو None
print(result.evidence_list)     # كل الأدلة المستخلصة
print(result.hypotheses)        # كل الفرضيات (selected/rejected/low_confidence)
```

حدود تنقية السجلات (المدعوم وغير المدعوم) موثّقة في
[`docs/LOGGING_SUPPORTED_USAGE.md`](docs/LOGGING_SUPPORTED_USAGE.md).

## هيكل المشروع

```
autorca/
├── taxonomy/taxonomy.yaml
├── schemas/                     # عقود JSON Schema (مُتحقَّق منها آليًا)
├── rules/rules.config.json      # كل الأوزان والقواعد والحدود وfix_hints
├── config/rules_config.py       # نقطة تحميل وتحقق موحّدة
├── collectors/                  # مصادر حقيقية
│   ├── git_collector.py         # git diff فعلي عبر subprocess
│   └── file_collector.py        # قراءة ملفات log/traceback حقيقية
├── extractors/                  # Raw Input → Observation
├── evidence/evidence_builder.py # Observation → Evidence
├── engine/
│   ├── rule_engine.py           # Evidence → Hypothesis
│   └── scoring_engine.py        # raw score → confidence
├── rca_request/rca_request_builder.py  # Hypothesis المختارة → حمولة الـ LLM
├── validation/final_rca_validator.py   # يتحقق من التزام مخرج الـ LLM
├── reporting/incident_report_renderer.py  # تقرير نصي مقروء (حتمي بالكامل)
├── cli/main.py                  # نقطة الدخول الحقيقية: autorca analyze
├── pipeline.py                  # نقطة الدخول الموحّدة (Orchestrator)
├── demo_run.py                  # سكريبت تعليمي ببيانات ثابتة (وليس CLI الحقيقي)
├── tests/
│   ├── test_rules_config.py
│   ├── test_smoke.py
│   ├── test_rca_request_builder.py
│   ├── test_schema_validation.py
│   ├── test_final_rca_validator.py
│   └── test_collectors_and_cli.py
└── docs/TECHNICAL_DEBT.md
```

## أنواع الأعطال المدعومة

| الرمز | النوع | الحالة |
|---|---|---|
| FT001 | Missing Environment Variable | ✅ مطبَّق بالكامل |
| FT002 | Missing Dependency | ✅ مطبَّق بالكامل |
| FT003 | Port Conflict | ✅ مطبَّق بالكامل |
| FT004–FT010 | أنواع أخرى | 🔶 معرَّفة في Taxonomy فقط |

## الأمان: الوصول للملفات (Sprint 5)

كل قراءة ملف تمر على `access.AccessPolicy` (خمس دوال، `AuthorizedFile` /
`AuthorizedDir`)، و`FileCollector` و`GitCollector` يأخذان الكائنات لا المسارات.
الضمانات والقيود الكاملة — بما فيها سياسة الـhard link، حدود الحجم، سياسة
الـworktrees، وحدود لينكس/ماك/ويندوز — في `docs/SECURITY_FILE_ACCESS.md`.

ملخص التغييرات الخارجية في Sprint 5:

| التغيير | الأثر |
|---|---|
| توكن الويب إلزامي | أي سكربت ينادي `/api/analyze` بلا توكن يرجع 401 |
| الجذور إلزامية (ويب وCLI) | مسار برّه الجذور يرجع رسالة موحدة (400 ويب / exit 1 في CLI) |
| رسالة رفض واحدة | لا تفريق بين «غير موجود» و«برّه الجذر» و«غير مسموح» |
| `--allow-root` في CLI | الملفات برّه `--repo` تحتاج `--allow-root` |
| worktrees مرفوضة افتراضيًا | تحتاج `AUTORCA_GIT_DIRS` |
| alternates مرفوض | مستودع فيه `objects/info/alternates` يتوقف |
| ويندوز مرفوض عند البدء | `exit 2` برسالة واحدة، بلا traceback |

## الخطوات التالية (غير مكتملة بعد)
- ربط LLM حقيقي بدل `fix_hints` الثابتة (المكان جاهز: `rca_request_builder.py` → `final_rca_validator.py`)
- GitHub Actions API integration (استدعاء حي بدل ملفات محفوظة يدويًا)
- Docker daemon / Kubernetes Collectors (لجلب logs مباشرة من بيئة التشغيل)
- `models/*.py` — تمثيل Python كامل مطابق لـ schemas/*.json
\n## Development Notes
\n### Development
\n### Development

## الترخيص

MIT — راجع `LICENSE`.
