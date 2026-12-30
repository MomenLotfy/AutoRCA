# AutoRCA — Evidence-Based Root Cause Analysis Engine

نظام تحليل جذري لأعطال CI/CD مبني على مبدأ واحد: **الـ LLM لا يختار السبب
الجذري — هو فقط يشرحه.**

الإصدار الحالي **0.2.0** (المصدر الوحيد في `version.py`). التشغيل
واستكشاف الأخطاء في `docs/RUNBOOK.md`، والتغييرات في `CHANGELOG.md`،
وعملية الإصدار في `docs/RELEASING.md`.

```
Raw Inputs → Observations → Evidence → Rule Engine → Hypotheses
   → Decision Rules → Selected Root Cause → LLM → Explanation + Fix + PR
```

## التشغيل

~~~bash
pip install -r requirements.txt
python -m pytest tests -q
python -m evaluation.gate
~~~

راجع `docs/TECHNICAL_DEBT.md` للدين الفني، و`docs/EVALUATION_BASELINE.md` لخط أساس التقييم.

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
| `AUTORCA_WEB_HOST` | `127.0.0.1` | عنوان الاستماع. |
| `AUTORCA_WEB_PORT` | `5000` | منفذ الاستماع (`PORT` يعمل أيضًا). |
| `AUTORCA_WEB_TOKEN` | غير مضبوط | توكن صريح؛ كل طلب يتطلب `Authorization: Bearer <token>` أو `X-AutoRCA-Token`. |
| `AUTORCA_WEB_TOKEN_FILE` | غير مضبوط | ملف توكن محدد صراحة (0600)؛ غيابه خطأ عند البدء. |
| `AUTORCA_ALLOWED_ROOTS` | **إلزامي** | قائمة مجلدات موجودة مفصولة بـ `:`؛ أي مسار خارجها يُرفض، والخادم يرفض البدء بدونها دائمًا حتى على loopback. |
| `AUTORCA_HISTORY_DIR` | غير مضبوط (مغلق) | مسار مطلق لسجل تحقيقات اختياري: ملخصات منقحة فقط، آخر 200، مجلد 0700 وملف 0600. |
| `AUTORCA_MAX_FILE_BYTES` | `8 MiB` | سقف حجم الملف الواحد؛ السقف الصلب 64 MiB وقيمة أكبر ترفض البدء. |
| `AUTORCA_RATE_LIMIT` | `10` | أقصى عدد طلبات تحليل لكل عميل داخل النافذة. |
| `AUTORCA_RATE_WINDOW_SECONDS` | `60` | طول النافذة الزمنية بالثواني. |

المصادر في الويب: traceback وdocker log وCI log وKubernetes pod/events
وDocker events وkernel log، بمسار على الخادم أو رفع multipart في الذاكرة
فقط (لا يُكتب على القرص أبدًا)، والمستودع اختياري عند تقديم أدلة.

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

| الرمز | النوع | المصادر |
|---|---|---|
| FT001 | Missing Environment Variable | traceback, git diff, CI log, docker log، وKubernetes logs لـ Node/Java/Go برسالة صريحة وإثبات تحطم الـ pod |
| FT002 | Missing Dependency | traceback, git diff، وKubernetes logs لـ Node/Java/Go مع إثبات التحطم |
| FT003 | Port Conflict | docker log، وKubernetes logs مع إثبات التحطم |
| FT011 | Container Memory Limit OOM | docker events + kernel log، أو `--k8s-pod` |
| FT012 | Image Pull Failure | `--k8s-pod` |
| FT013 | Missing ConfigMap or Secret | `--k8s-pod` |
| FT007 | failing_liveness_probe | Kubernetes |
| FT009 | dependency_unreachable | Kubernetes |
| FT010 | permission_denied | Kubernetes |
| FT014 | bad_command | Kubernetes |
| FT015 | unschedulable_pod | Kubernetes |
| FT004-FT006, FT008 | معرَّفة في Taxonomy فقط | - |

### تشخيص OOM

~~~bash
docker events --since <start> --until <end> --format '{{json .}}' > docker_events.jsonl
sudo journalctl -k -o short-unix --since "@<start>" --until "@<end>" > kernel.log
python -m cli.main analyze --repo "$PWD" --environment local --no-diff \
  --docker-events "$PWD/docker_events.jsonl" --kernel-log "$PWD/kernel.log"
~~~

لا يشخّص إلا لو سطر OOM من النوع `CONSTRAINT_MEMCG` وحدث `die` بكود 137 لنفس الـ container خلال 5 ثوانٍ، وإلا يمتنع.
مدعوم: cgroup v2 مع systemd driver. الويب يستقبل المصدرين بمسار أو رفع.
سجل الـ kernel قد يحتوي اسم الجهاز؛ احذفه قبل المشاركة.

أكواد الخروج: `0` تشخيص، `2` امتناع، `1` فشل، `3` منصة غير مدعومة.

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

## التثبيت

~~~bash
bash install.sh
autorca k8s <pod> -n <namespace>
autorca analyze --k8s-pod pod.json
~~~

أو بدون تثبيت Python (تحليل ملفات محفوظة فقط):

~~~bash
docker build -t autorca .
docker run --rm --network none -v "$PWD:/data:ro" autorca analyze --k8s-pod pod.json
~~~

نفس الصورة بتشغّل الويب بتجاوز الـ entrypoint. التوكن والجذور
المسموحة إلزاميين زي التثبيت المحلي بالظبط، والصورة مفيهاش قيم
افتراضية لأي واحد فيهم، والخادم بيرفض البدء من غيرهم. مفيش
kubectl في الصورة بقرار مقصود: الجمع الحي محتاج بيانات اعتماد
الـ cluster، ومكانها التثبيت المحلي مش الصورة.

    docker run --rm -p 127.0.0.1:5000:5000 \
      -e AUTORCA_WEB_HOST=0.0.0.0 \
      -e AUTORCA_ALLOWED_ROOTS=/data \
      -e AUTORCA_WEB_TOKEN_FILE=/run/secrets/autorca_token \
      -v "$PWD/evidence:/data:ro" \
      -v "$PWD/autorca_token:/run/secrets/autorca_token:ro" \
      --entrypoint python autorca /app/web_app.py

انشر البورت على loopback بس إلا لو فيه proxy بيقدّم TLS قدامها.
التاريخ الاختياري: ضيف AUTORCA_HISTORY_DIR=/history و named volume
على /history؛ الصورة مجهزاه بملكية uid 10001 وصلاحية 0700، وأي
bind mount لازم يكون كده أصلًا وإلا التاريخ هيترفض من غير ما
التشخيص يضيع.

## تحليل pod بأمر واحد

~~~bash
python -m collectors.k8s_collect <pod> -n <namespace> [--context C] [--repo /path/to/app]
~~~

يستخدم `kubectl get` و `kubectl logs` فقط، ويحذف env و command و annotations قبل الحفظ.
`bash lab/k8s_lab.sh` يصنع أعطالًا حقيقية على cluster تجريبي (kind) ويقيس نتيجة الأداة.

## التشغيل داخل CI/CD

~~~yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 2}
- if: failure()
  uses: MomenLotfy/AutoRCA@main   # ثبّته على commit SHA
  with:
    k8s-pod: pod.json
~~~

المخرجات: `status` و `reason` و `root-cause` و `report`. الامتناع لا يُفشل الـ job إلا مع `fail-on-abstain: "true"`.
لـ GitLab و Jenkins راجع `integrations/`. ومن الـ CLI: `--format json` (خطأ الأمر = `64`).

## حالة المشروع والناقص

- [x] Kubernetes: OOMKilled من `kubectl get pod -o json` (CrashLoopBackOff عرض، وسببه من الـ logs)
- [x] Logs لـ Node/Java/Go والـ missing-env، بشرط إثبات تحطم الـ pod؛ الغامض يمتنع
- [x] تقرير أوضح: الحكم أولًا، ثقة موسومة كوزن قاعدة، أدلة مناقضة وخطوة تالية حتمية
- [x] الويب: كل المصادر بمسار أو رفع في الذاكرة، وسجل تحقيقات اختياري منقح
- [x] مخرج JSON بدون LLM وتكامل GitHub Actions (قوالب GitLab و Jenkins غير مجرّبة على runner حقيقي بعد)
- [x] قياسات أداء مؤرخة (`docs/PERFORMANCE.md`) وسجل العمليات الفرعية (TD-011)
- [x] إصدار واحد المصدر 0.2.0 وCHANGELOG وصورة مثبّتة الـ digest بقائمة نسخ صريحة ودليل تشغيل (`docs/RUNBOOK.md`)
- [x] نشر الصورة على GHCR عند دفع tag إصدار vX.Y.Z فقط (أول نشر عند tag v0.2.0؛ دفع الفروع لا ينشر أبدًا)
- [ ] اختبار مستقل على أعطال حقيقية من خارج الـ corpus (63 حادثة؛ تشخيص صحيح 37، امتناع خاطئ 0.1395، تشخيص خاطئ صفر)
- [ ] Correlation زمني عام عبر الخدمات (الموجود: OOM وربط log الـ pod بتحطمه)
- [ ] FT004-FT006 وFT008: معرَّفة في Taxonomy فقط، بلا تشخيص بعد

## الترخيص

MIT — راجع `LICENSE`.
