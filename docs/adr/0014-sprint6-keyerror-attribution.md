# ADR-0014: إسناد الـKeyError — التمييز بين environment lookup وmapping access

- **التاريخ:** 20 ديسمبر 2026
- **الحالة:** منفَّذ في الشجرة، **غير مُعتمد للدمج** (بانتظار مراجعة مستقلة وتحديث baseline منفصل)
- **هوية القواعد:** `rules-config-v2` (كانت `rules-config-v1`؛ دلالات القواعد اتغيرت، فالمعرّف لازم يعكسها)
- **المرحلة:** Sprint 6
- **يخص:** `extractors/missing_env_extractor.py`، `rules/rules.config.json` (CR001/CR002/CR006/CR007)

## السياق: المشكلة

`KeyError` واحد كان كافيًا لإصدار FT001 بثقة 0.55. المسار: الـextractor بيقرأ **نص الرسالة بس** (`missing_env_extractor.py:10-13`)، والقواعد الثلاثة كانت `conditions: []` أي مطابقة دائمة (`evidence_builder.py:111-112`)، والوزن 0.55 فوق العتبة 0.50 والفجوة 0.55 ≥ 0.15. يعني **غياب الدليل كان بيتعامل كأنه دليل**. النتيجة: `settings["DB"]`، `assert d["DB"]`، `json.loads(...)["DB"]`، `vars(args)["x"]`، `__getitem__` مخصص، ومكتبة تالتة كلهم FT001.

## القرار 1: فصل استخراج المفتاح عن إسناد العملية

- **Key Extraction** (إيه المفتاح المفقود) مستقل تمامًا، ولا يثبت ولا ينفي أي تصنيف.
- **Lookup Attribution** (إيه العملية المسؤولة) بيتحسب من البلوك: الإطارات + سطور الكود.
- الحقول جوه `Observation.data`: `lookup_kind` (`env_lookup` / `mapping_access` / `unknown`)، `lookup_evidence`، `context_kind` (`production` / `test_failed` / `test_passed_echo` / `assertion` / `unknown`).
- **مفيش تعديل في schema** ولا رفع `schema_version`: `data` هو نقطة الامتداد الموجودة (`minProperties: 1`، بلا قيد على الخصائص).

## القرار 2: مفيش استنتاج للبيئة من الشكل

مرفوض صراحةً: المفتاح Uppercase، اصطلاحات التسمية، نص الرسالة لوحده، التنفيذ في CI، وإطار `__getitem__` عام. الأدلة المقبولة:

- **E1**: subscript هدفه `os.environ` في سطر إطار غير مكتبي، بمفتاح literal مطابق للمفتاح المرمي، أو بمؤشر غير literal وهو الـsubscript الوحيد في السطر. لو فيه subscript تاني بنفس المفتاح → `unknown` (غموض).
- **E2**: إطار `os.py` (أو `<frozen os>`) بدالة `__getitem__` **مع سطر** `raise KeyError(key)`. الإطار لوحده مش دليل.
- **`os.getenv`** مرفوض تمامًا: ما بترميش `KeyError`، فمش ممكن تكون سبب الاستثناء.
- **الأسماء المستعارة** (`environ[K]`, `env[K]`) بتعتمد على E2 بس؛ الاسم مش دليل.

## القرار 3: السياق — غياب علامات الاختبار مش إنتاج

ده القرار الأهم والأغلى. القاعدة القديمة الضمنية («مفيش علامات اختبار → إنتاج») **اتلغت**: غياب الدليل مش دليل.

- `production` بتتطلب **علامة إنهاء عملية** مربوطة بنفس العملية: `Application startup failed` أو `<label> exited with code N`، **وبنفس بادئة اللوج** بتاعة البلوك (`api-1  |`). علامة من عملية تانية أو بدون إسناد = `unknown`.
- `exited with code N` لوحدها **مش كافية**: لازم تطابق الـlabel مع البلوك.
- علامة جوه بلوك مملوك لاختبار أو مع `Captured log call` **مش** بتثبت إنتاج (أولوية ربط الاختبار).
- `assertion` بتلغي التشخيص حتى لو الـlookup env.
- لو فيه دليل اختبار بس الربط باختبار واحد مش ممكن → `unknown` (مش production).
- `test_failed` + `env_lookup` **بيفضل FT001** (Variant B): تنفيذ CI لوحده مش سبب للامتناع.

**التكلفة المقاسة:** 4 تشخيصات FT001 حقيقية بقت امتناع (`INC-FT001-01/-05/-07/-08`) لأن لوجاتها traceback عريان بدون علامة إنهاء. المالك قبل التكلفة صراحةً بدل التخمين.

## القرار 4: هوية الـdedup

`(key, block_index, lookup_kind)` بدل اسم المفتاح لوحده. حدود البلوك: أكبر موضع من `Traceback (most recent call last)` / `=== FAILURES ===` / header قسم pytest. السياق **مش** جزء من الهوية لأنه خاصية للبلوك، فبلوكين مختلفين = هويتين مختلفين تلقائيًا. مقاس: نص متكرر في بلوك واحد = 1؛ tracebackين في قسم = 2؛ متسلسل بنفس المفتاح = 2؛ dict ثم env = 2.

## القرار 5: CR002 — منع التجاوز

`CR002` (سطر `KEY=` اتشال من `.env`) كان بيصدر FT001 لوحده، فبيلتف على السياسة كلها: `INC-DECOY-01` كان FT001 0.55 من غير أي خطأ، و`INC-FT001-04` كان بياخد 0.90 بالتعزيز. الحل الأدنى: **نفس شرطي الأهلية** على CR002 (`lookup_kind` + `context_kind`). سطر الـdiff ما بيحملش الحقلين، فالشرطين مستحيل يتحققوا → CR002 بقى غير قادر على إصدار دليل، وده مقصود.

**الأثر (مقاس):** `INC-DECOY-01` بقى امتناع صحيح (Known Issue اتحل)، و`INC-FT001-04` بقى امتناع (فقد خامس). مفيش أثر على FT002/FT003: `CR004` بيشتغل على أنواع ملفات تانية ولسه شغال، والـdiff observation بيتطابق مع CR002 الأول لكن شرطه بقى فاشل، فبيروح لـCR004 اللي شرط الملف بتاعه مش بيتحقق لـ`.env`.

## حدود معروفة

1. كائنات dict-like بتقرأ البيئة (`env["DB_HOST"]`) بتقع في `mapping_access` → امتناع.
2. لوج بدون سطر كود وبدون سطر رفع (`<frozen os>` فقط) → `unknown`.
3. لوج إنتاج حقيقي فيه مخرجات pytest غير مرتبطة → `unknown` (مقاس).
4. `mapping_access` معناها «subscript على هدف مش بيئة»، مش إثبات إن الكائن dict.
5. `KeyError: 3` والمفاتيح المجردة غير المعرّفة بره النطاق (مفيش observation).
6. `data["key"]` هو النص الخام بدون فك escapes.
7. `INC-FT002-05` لسه امتناع غلط (ADR-0002)، و`INC-DECOY-04` لسه false diagnosis (CR005).

## ترحيل الـfixtures في الاختبارات

تغيير السياسة كسر 48 اختبارًا (35 فشل + 13 خطأ) في 15 ملف، كلهم من fixtures بتغذّي الـpipeline بـtraceback عريان. التصنيف:

| النوع | الملفات | المعالجة |
| --- | --- | --- |
| فشل إنتاج حقيقي | `test_smoke`, `test_redaction_integration`, `test_cli_access`, `test_collectors_and_cli`, `test_git_collector_security`, `test_fd_hygiene`, `test_web_app`, `test_web_security`, `test_rca_request_builder`, `test_schema_validation`, `test_final_rca_validator`, `test_llm_integration` | علامة إقلاع حقيقية (`ERROR:    Application startup failed. Exiting.`) أو بادئة عملية + `exited with code N` مطابقة، جوه البلوك التشخيصي |
| اختبار مملوك | `test_smoke` (ci_log) | بلوك pytest فاشل حقيقي بعلامات (`FAILURES`/`FAILED`/`1 failed`) → `test_failed` وبيفضل FT001 |
| بلا سياق | `test_real_scenarios` | الـstderr الملتقط فيه traceback عريان؛ الاختبار بقى يثبت إن المحرك **بيرفض** يخترع سببًا (`selected no root cause`) |
| snapshot البوابة | `test_evaluation_gate` | بيفضل أحمر لحد كوميت الـbaseline المنفصل — ده وظيفته |

كل تغيير في fixture جوّه ملف اختبار موجود، ومفيش حذف ولا skip ولا xfail ولا تخفيف تأكيدات. التأكيدات اللي اتغيرت (0.90 → 0.55، عدد الأدلة 2 → 1) بتعكس إن دليل الـdiff مابقاش مؤهل، وده مقصود.

## الـbaseline

**اتحدّث في كوميت منفصل بموافقة صريحة.** (القسم ده كان بيقول "ما اتلمسش" لحد ما الموافقة وصلت.)

- النسخة القديمة: sha256 `2f71b32b19209d9b7bc1e100451ce39dfc537642353f986c763b27b061be4a8d`، متأرشفة بايت-ببايت في `docs/baseline-archive/evaluation-baseline-before-sprint6.json` (نفس الهاش).
- النسخة الجديدة: sha256 `142d54c21c2e6d661970f66945ebcc5f279ae5c5ebf9a8a94c372741ab6d3fe4` (47,166 بايت).
- الطريقة: مقارنة حقل-بحقل بين الـbaseline المؤرشف ومخرج المحرك الحالي، واستبدال الحقول المتغيرة فقط. **مفيش استخدام لـ`--write-baseline`**، والملف الناتج مطابق بايت-ببايت لمخرَج `serialize_payload(current_payload())`، يعني مفيش أي تحرير يدوي جوّاه.
- المحاسبة: 124 فرق بترصده البوابة = 1 `rules_config_id` + 76 حقل حادثة في 10 حوادث (50 حقل قرار + 20 تسجيل دليل + 6 `key_evidence`) + 47 ورقة مقياس. زيادة على كده، 8 نصوص `explanation` لنفس الـ8 حوادث اللي قرارها اتغير اتحدّثت (نص مشدود من القرار، والبوابة مش بترصده). إجمالي الحقول المستبدلة على مستوى السجل: 96.
- مفيش تغيير في `corpus` ولا `corpus_schema_version` ولا `supported_failure_types`/`unsupported_failure_types`.
- `python -m evaluation.gate` بقى بيطلع صفر فروق، والاختبار `test_repository_baseline_matches_current_engine` بقى أخضر.
- **الاعتماد مش ادعاء:** الانتقال مسجّل كـ«مطبّق» تقنيًا؛ الحكم على Sprint 6 نفسه لسه بمراجعة مستقلة من صاحب القرار.
