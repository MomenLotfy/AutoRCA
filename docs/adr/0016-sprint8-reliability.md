# ADR-0016: موثوقية Sprint 8 — ميزانية زمن، إيقاف نظيف، وعقد دليل مُتحقَّق

- **التاريخ:** 22 ديسمبر 2026
- **الحالة:** منفَّذ، بانتظار المراجعة المستقلة
- **المرحلة:** Sprint 8
- **يخص:** `engine/deadline.py` (جديد)، `engine/decision.py`، `pipeline.py`،
  `cli/main.py`، `web_app.py`، `collectors/git_collector.py`،
  `llm/openai_client.py`، `reporting/incident_report_renderer.py`

## السياق

بعد Sprint 7 كان القرار الحتمي سليم لكن الطلب نفسه بلا سقف زمن: أي مصدر بطيء
أو مستودع كبير كان بيخلّي الطلب معلّق بلا نهاية، والـCLI كان بيطلع traceback
خام لأي استثناء غير متوقع، والـweb كان بيضيّع القرار الحتمي لو فشل التحقق من
`FinalRCA`، وإيقاف الخادم كان بيقطع الطلبات الجارية، وفشل الاستخلاص كان
بيختفي من التقرير لما يكون فيه تشخيص. وكمان `git` كان بيتقتل كعملية واحدة:
الأبناء (hooks، external diff) كانوا بيفضلوا شغالين بعد الـtimeout.

## القرار 1: ميزانية واحدة لكل طلب، `time.monotonic` فقط

`engine/deadline.py` بيعرّف `Deadline` بـ`budget` افتراضي **120 ثانية**،
و`timeout_for(stage, cap)` بترجّع `min(cap, remaining)`. الميزانية بتتعمل
**مرة واحدة** عند حد الطلب: في الـCLI في أول `run_analyze`، وفي الـweb جوّه
`_handle_analysis` بعد ما الطلب يتقبل (بعد المصادقة والـrate limit وحجز
الـslot) — يعني الطلب المرفوض (401/429/503/413) ما بيستهلكش ميزانية أصلًا،
وده اللي `tests/test_web_lifecycle.py::test_deadline_is_created_before_the_slot_is_acquired`
بيتحقق منه. وبتتمرر صريحًا لكل مرحلة — مفيش global ومفيش thread-local ومفيش
إعادة ضبط لكل مرحلة.

`check(stage)` بترمي `DeadlineExceeded(stage, remaining)`، و`Cancelled(stage)`
لو مؤشر الإلغاء اشتغل. الإلغاء بيتفحص **قبل** انتهاء الميزانية، فالخادم اللي
بيتوقف مش بيدّعي انتهاء وقت.

**ليه `monotonic`:** تغيير ساعة النظام (NTP، تصحيح يدوي) ما يمدّش أو يقصّر
الميزانية. `tests/test_pipeline_deadline.py::test_budget_never_reads_the_wall_clock`
بيفشل لو أي حد رجّع `time.time` للمسار ده.

## القرار 2: `DEADLINE_EXCEEDED` و504 فقط قبل القرار

`REASON_DEADLINE_EXCEEDED` اتضاف لمجموعة الأسباب المغلقة (بقت 9)، وحالته
`analysis_failed` — **مش** امتناع: الامتناع معناه "التحليل اكتمل والدليل مش
كافي"، والوقت اللي خلص معناه "التحليل ما اكتملش".

| الحالة | HTTP | CLI |
| --- | --- | --- |
| `analysis_failed` + `DEADLINE_EXCEEDED` | **504** | 1 |
| `analysis_failed` + أي سبب تاني | 500 | 1 |
| `abstained` / `unsupported` | 200 | 2 / 3 |
| `diagnosed` | 200 | 0 |

**بعد** ما القرار الحتمي يتكوّن، انتهاء الوقت في خطوة الـLLM مش 504: القرار
موجود وبيترجع 200 مع `llm_error_code = LLM_TIMEOUT`. الـ504 محجوز للحالة
الوحيدة اللي مفيش فيها قرار.

## القرار 3: الإيقاف بيصفّي (drain) قبل ما يقفل

`AutoRCAHandler` بقى فيه `shutting_down` (Event)، عدّاد `active_requests`،
و`drained` (Event). عند `SIGTERM`/`SIGINT`:

1. الإشارة بتشغّل `shutting_down` وبتفتح thread منفصل (استدعاء
   `server.shutdown()` من داخل الـhandler بيعمل deadlock).
2. الـlistener **لسه مفتوح**: أي طلب جديد بياخد `503` + `Retry-After: 1`
   (مش connection reset).
3. الطلبات الجارية بتكمل لحد `SHUTDOWN_GRACE_SECONDS = 12`. لو خلصت قبل كده،
   `drained` بيقفل فورًا.
4. بعد المدة (أو بعد التصفية) بيتفعّل `cancel_requested`، وبعدها
   `server.shutdown()` و`server.server_close()`.
5. الإشارة التانية أثناء التصفية بتمشي **مسار الإغلاق السريع**: بتفعّل
   `cancel_requested`، وبتشغّل thread منفصل بينفّذ `server.shutdown()` ثم
   `server.server_close()`، وبعدهم بيتكتب تقرير `phase=closed`، و`main()`
   بيرجع **1** — الإغلاق بيتم فعلًا، ومفيش خروج قسري (`os._exit`)، ومفيش
   ادعاء إيقاف نظيف.

رموز الخروج، بموافقة المالك:

| الحالة | رمز الخروج |
| --- | --- |
| تصفية نظيفة (كل الطلبات خلصت داخل المدة) | **0** |
| المدة خلصت وفي طلبات لسه شغالة (اتفعّل الإلغاء) | **1** |
| إشارة تانية أثناء التصفية | **1** (مسار سريع) |

وفشل إنهاء عملية git بيتسجل كفشل لوحده (`git process group could not be
terminated`) وبيرمي `GitCollectorError` — مفيش أي سطر أو رد بيدّعي إن الإلغاء
نجح. وفي التصفية، التقرير بيقول `subprocesses=not_tracked` لأن مفيش سجل
عمليات على مستوى الخادم (TD-011)، و`llm_socket=not_claimed` لأن الـsocket مش
قابل للمقاطعة.

## القرار 4: إعادة المحاولة على عمليات git القراءة فقط

`GIT_RETRY_ATTEMPTS = 2` على `OSError` فقط (فشل تشغيل العملية نفسها)، بـ
`GIT_RETRY_BASE_SECONDS = 0.1` + jitter محدود `0.05`، والـsleep بيتحسب جوه
الميزانية المتبقية. مفيش إعادة محاولة على خروج git برمز خطأ (ده نتيجة حقيقية)،
ومفيش إعادة محاولة للـLLM إطلاقًا (كل محاولة تكلفة وممكن تكون غير حتمية).

## القرار 5: قتل مجموعة العملية، مش العملية بس

`subprocess.run(timeout=)` بيقتل الابن المباشر وبيسيب أحفاده. `_run_git_once`
بقى بيستخدم `Popen(..., start_new_session=True)` وبعدين:

1. `SIGTERM` لمجموعة العملية (`os.killpg`)،
2. انتظار لحد `_TERMINATION_GRACE_SECONDS = 2.0`،
3. `SIGKILL` للمجموعة لو لسه موجودة،
4. تحقق فعلي (`os.killpg(pgid, 0)` + فحص `/proc` للأبناء) — لو فيه حاجة
   فضلت، `GitCollectorError` بترمى بدل ادعاء نجاح.

`tests/test_git_collector_termination.py` بيشغّل عملية حقيقية بتعمل fork لابن
بيتجاهل `SIGTERM`، وبيتحقق إن مفيش عملية فضلت بعد الاستدعاء.

## القرار 6: تحقق عقد الدليل عند الحد، في الإنتاج

`validate_evidence_contract()` بتتحقق من كل عنصر دليل ضد
`schemas/evidence.schema.json` **قبل** ما الـ`RuleEngine` تشوفه، وبترمي
`EvidenceContractError` (عطل داخلي، مش مدخل مستخدم). الـschema **موصوف
بإصدار** (`schema_version` في كل عنصر دليل)، وSprint 7 وسّعه (+6/−3: حقول
الفرضية والدليل الجديدة)، وSprint 8 **ما عدّلوش**: اللي اتغيّر هو التحقق اللي
بيقرأ منه، مش الملف.

**استثناء واحد موثّق:** صيغة `analysis_id` ملك المستدعي — الإنتاج بيستخدم
`AR########-###` والـevaluation harness بيستخدم معرّفات الـcorpus (`INC-…`).
عشان كده التحقق بيعمل normalize للمعرّف في نسخة مؤقتة، وبيتحقق بدل منه إن كل
عناصر الدليل ليها نفس المعرّف غير الفاضي. كل حقل تاني بيتحقق حرفيًا.

## القرار 7: حالة كل extractor بتتكتب في كل نتيجة

`PipelineResult.extraction` تايبل من `{extractor_id, source, outcome}` بخمس
حالات منفصلة:

| الحالة | المعنى |
| --- | --- |
| `completed_with_evidence` | اشتغل وطلع observations |
| `completed_without_evidence` | اشتغل ومطلعش حاجة |
| `failed` | رمى استثناء (نوعه ورسالته المنقّاة) |
| `skipped` | مصدره مش موجود في الطلب |
| `cancelled_or_timed_out` | الوقت خلص أو الإلغاء قبل ما يبدأ |

`failed` و`cancelled_or_timed_out` بيقولوا في التقرير والـJSON **"evidence not
obtained"** و**"not evidence of absence"** — عشان ما يتقروش كدليل على عدم
وجود العطل. التقرير البشري بيعرض القسم ده لكل نتيجة (تشخيص أو امتناع أو فشل)،
قبل التشخيص.

## القرار 8: `llm_error_code` مجموعة مغلقة

`LLM_TIMEOUT`, `LLM_CLIENT_ERROR`, `LLM_OUTPUT_INVALID`,
`LLM_OUTPUT_REJECTED`, `LLM_UNEXPECTED_ERROR`. `llm_error` فضل string كما هو
(العقد القديم ما اتكسرش)، والكود الجديد بيتحط جنبه. فشل التحقق من
`FinalRCA` (`FinalRCAValidationError`) بقى **ما بيضيّعش** القرار الحتمي: كان
بيسقط لـ500 عام ويرمي النتيجة، ودلوقتي بيرجع 200 مع `LLM_OUTPUT_REJECTED`.

## البدائل المرفوضة

| البديل | ليه اترفض |
| --- | --- |
| `signal.alarm` / مؤقت عملية | بيقطع أي حاجة، مش قابل للتمرير لكل مرحلة، وبيتعارض مع threads الـweb |
| مهلة لكل مرحلة بس (بدون ميزانية كلية) | مراحل كتير × سقفها = طلب بلا سقف فعلي |
| إعادة محاولة الـLLM | تكلفة + نتيجة غير حتمية + تكرار الشرح |
| `server.shutdown()` من داخل الـhandler | deadlock موثّق في `http.server` |
| قتل الابن المباشر بس | أحفاد git بيفضلوا شغالين (اتثبت في Sprint 8) |
| تعديل `schemas/evidence.schema.json` | ملف مجمّد؛ التحقق بيتغيّر مش الـschema |

## الأدلة

- `tests/test_pipeline_deadline.py` — الميزانية، الانتهاء قبل البدء، الإلغاء
  في نص الاستخلاص، عزل فشل extractor، وفشل كلهم = `analysis_failed`.
- `tests/test_web_lifecycle.py` — سيرفر HTTP حقيقي: 503 + `Retry-After` من
  listener مفتوح، تصفية بتستنى الطلبات، تزامن حقيقي بـ`Barrier`، 504/500/200،
  الخمس أكواد، و`SIGTERM` → exit 0 في عملية منفصلة.
- `tests/test_cli_failure_boundary.py` — استثناء غير متوقع = سطر واحد منقّى،
  مفيش traceback ولا مسار، و130 للـCtrl-C، وميزانية واحدة لكل طلب.
- `tests/test_evidence_contract.py` — عقد الدليل عند الحد، والاستثناء الموثّق.
- `tests/test_report_extraction.py` — الخمس حالات في التقرير، والصياغة
  الصريحة لحالتَي "الدليل ما اتجابش".
- `tests/test_git_collector_termination.py` — قتل مجموعة العملية بتحقق فعلي.

## النتيجة

مفيش تغيير في القرار الحتمي: بوابة التقييم لسه بتفشل بنفس **29** فرق
(`rules_config_id` + 9 حقول في `INC-DECOY-04` + 19 ورقة مقاييس) لأن الـbaseline
لسه مش متحدّث بموافقة منفصلة. `rules_engine`, `scoring`, `evidence_builder`,
`schemas`, `evaluation`, الـcorpus، والـbaseline ما اتلمسوش في Sprint 8.

## الدين التقني المسجَّل هنا

- **TD-008**: Idempotency مؤجّل — مفيش `Idempotency-Key` ولا تخزين نتائج،
  فالطلب المتكرر بيتحسب مرتين. مؤجّل بموافقة المالك.
- **TD-009**: الـsocket بتاع الـLLM مش قابل للمقاطعة من برّه؛ انتهاء الميزانية
  بيتحقق منه قبل وبعد النداء، لكن النداء نفسه بيستنى `timeout_seconds`.
- **TD-010**: تحقق عقد الدليل بيعمل normalize لـ`analysis_id` (شوف القرار 6).
