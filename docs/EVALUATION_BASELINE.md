# الأساس المرجعي لتقييم جودة التشخيص، Sprint 1C

الملف ده بيسجّل نتيجة محرك القرار **زي ما هو** على corpus مُعنوَن، قبل أي إصلاح.
الغرض إن أي تغيير في القواعد أو الأوزان أو العتبات بعد كده يبقى مقاس على أساس
معروف، مش على انطباع. الأرقام هنا اتجاهية وليست دقة إنتاج: الـcorpus صغير ومكتوب يدويًا.

## ١. إزاي تشغّل

```bash
python -m evaluation.harness                    # يطبع الـpayload كامل (مقاييس + سجل كل حادثة)
python -m evaluation.harness --write-baseline    # يعيد توليد evaluation/baseline.json
python -m evaluation.gate                        # يقارن الحالة الحالية بالـbaseline، exit 1 عند أي فرق
python -m pytest tests/test_evaluation_gate.py -q
```

كل التشغيل محلي: مفيش شبكة، مفيش LLM، مفيش git، ومفيش مولدات غير حتمية. كل حادثة
بتعدي على `AnalysisPipeline.run` الحقيقي، مفيش mock للـpipeline.

## ٢. حالة نقطة البداية

| البند | القيمة |
| --- | --- |
| الفرع الأساسي | `main` عند `002352a` |
| عدد الاختبارات على `main @ 002352a` | **168** اختبار في 14 ملف (`pytest --collect-only`) |
| رقم 538 | كان على فرع Sprint 1B، لأن الفرع ده فيه ملفات redaction إضافية |
| README | لسه بيقول 87 اختبار؛ الرقم قديم ولم يُعدّل في السبرنت ده (خارج النطاق) |
| بعد Sprint 1C | **232** اختبار (168 + 64) |

## ٣. الـcorpus

عدد الحوادث: **33**، المتوقع تشخيصها 18، والمتوقع فيها امتناع 15.

| التصنيف | العدد | إيه اللي بيقيسه |
| --- | --- | --- |
| أنواع مدعومة (diagnose) | 18 | precision وrecall لكل نوع |
| decoy (امتناع متوقع مع دليل مضلل) | 4 | false positive rate |
| امتناع حقيقي (مفيش عطل أو النوع بره الـtaxonomy) | 4 | correct abstention rate |
| أنواع غير مدعومة FT004-FT010 (امتناع متوقع) | 7 | false diagnosis على الأنواع اللي النظام مش بيعرفها |

توزيع الأنواع المدعومة: FT001 = 8، FT002 = 6، FT003 = 4.

الأنواع غير المدعومة المغطاة: FT004، FT005، FT006، FT007، FT008، FT009، FT010، كل واحد بحادثة `abstain` واحدة على الأقل.

## ٤. المقاييس

| النوع | support | predicted | TP | FP | FN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| FT001 | 8 | 10 | 8 | 2 | 0 | 0.8 | 1.0 | 0.8889 |
| FT002 | 6 | 5 | 5 | 0 | 1 | 1.0 | 0.8333 | 0.9091 |
| FT003 | 4 | 5 | 4 | 1 | 0 | 0.8 | 1.0 | 0.8889 |

**Macro F1 على الأنواع المدعومة (FT001-FT003): 0.8956**

| المقياس | القيمة | التعريف |
| --- | --- | --- |
| False diagnosis rate | 0.2 | نسبة الحوادث اللي المتوقع فيها امتناع وطلع فيها تشخيص |
| Abstention rate | 0.3939 | نسبة الحوادث اللي النظام امتنع فيها |
| Correct abstention rate | 0.8 | نسبة الامتناع الصح من حالات الامتناع المتوقعة |
| Incorrect abstention rate | 0.0556 | نسبة الامتناع الغلط من حالات التشخيص المتوقعة |
| Decision error rate | 0.0556 | نسبة أخطاء القرار من حالات التشخيص المتوقعة (نوع غلط + امتناع غلط) |

الأنواع غير المدعومة **مش** بتتحول لـclass اسمه Abstention في الـmacro F1؛ الامتناع قرار مستقل، والـmacro محسوب على الثلاثة المدعومة بس.

### Confusion matrix

| متوقع \ فعلي | FT001 | FT002 | FT003 | NOT_DIAGNOSED |
| --- | --- | --- | --- | --- |
| ABSTAIN | 2 | 0 | 1 | 12 |
| FT001 | 8 | 0 | 0 | 0 |
| FT002 | 0 | 5 | 0 | 1 |
| FT003 | 0 | 0 | 4 | 0 |

`NOT_DIAGNOSED` حالة مستقلة، مش نوع عطل. `ABSTAIN` صف للحوادث اللي المتوقع فيها امتناع.

### المعايرة (وصفية)

| الثقة | عدد التشخيصات | صح | غلط | نسبة الصح |
| --- | --- | --- | --- | --- |
| 0.55 | 10 | 8 | 2 | 0.8 |
| 0.60 | 4 | 3 | 1 | 0.75 |
| 0.90 | 5 | 5 | 0 | 1.0 |
| 0.95 | 1 | 1 | 0 | 1.0 |

الثقة هنا = الـscore مقرّب لخانتين (`confidence_normalization` في `rules.config.json`)، فالقيم العملية قليلة (0.55 و0.60 و0.90 و0.95). الجدول ده تحليل وصفي، **مش** تقدير احتمالي مثبت: عيّنة 33 حادثة مش كفاية لمعايرة إحصائية.

## ٥. نتيجة كل حادثة

| الحادثة | البيئة | متوقع | فعلي | الثقة | التصنيف |
| --- | --- | --- | --- | --- | --- |
| INC-ABST-01 | production | امتناع | امتناع | - | correct_abstention |
| INC-ABST-02 | production | امتناع | امتناع | - | correct_abstention |
| INC-ABST-03 | staging | امتناع | امتناع | - | correct_abstention |
| INC-ABST-04 | local | امتناع | امتناع | - | correct_abstention |
| INC-DECOY-01 | production | امتناع | FT001 | 0.55 | false_diagnosis |
| INC-DECOY-02 | local | امتناع | FT001 | 0.55 | false_diagnosis |
| INC-DECOY-03 | staging | امتناع | امتناع | - | correct_abstention |
| INC-DECOY-04 | staging | امتناع | FT003 | 0.60 | false_diagnosis |
| INC-FT001-01 | production | FT001 | FT001 | 0.55 | correct_diagnosis |
| INC-FT001-02 | staging | FT001 | FT001 | 0.55 | correct_diagnosis |
| INC-FT001-03 | local | FT001 | FT001 | 0.55 | correct_diagnosis |
| INC-FT001-04 | production | FT001 | FT001 | 0.90 | correct_diagnosis |
| INC-FT001-05 | staging | FT001 | FT001 | 0.55 | correct_diagnosis |
| INC-FT001-06 | production | FT001 | FT001 | 0.90 | correct_diagnosis |
| INC-FT001-07 | local | FT001 | FT001 | 0.90 | correct_diagnosis |
| INC-FT001-08 | staging | FT001 | FT001 | 0.55 | correct_diagnosis |
| INC-FT002-01 | production | FT002 | FT002 | 0.55 | correct_diagnosis |
| INC-FT002-02 | staging | FT002 | FT002 | 0.55 | correct_diagnosis |
| INC-FT002-03 | production | FT002 | FT002 | 0.55 | correct_diagnosis |
| INC-FT002-04 | staging | FT002 | FT002 | 0.90 | correct_diagnosis |
| INC-FT002-05 | local | FT002 | امتناع | - | incorrect_abstention |
| INC-FT002-06 | production | FT002 | FT002 | 0.90 | correct_diagnosis |
| INC-FT003-01 | production | FT003 | FT003 | 0.60 | correct_diagnosis |
| INC-FT003-02 | staging | FT003 | FT003 | 0.60 | correct_diagnosis |
| INC-FT003-03 | local | FT003 | FT003 | 0.60 | correct_diagnosis |
| INC-FT003-04 | production | FT003 | FT003 | 0.95 | correct_diagnosis |
| INC-FT004-01 | production | امتناع | امتناع | - | correct_abstention |
| INC-FT005-01 | staging | امتناع | امتناع | - | correct_abstention |
| INC-FT006-01 | local | امتناع | امتناع | - | correct_abstention |
| INC-FT007-01 | production | امتناع | امتناع | - | correct_abstention |
| INC-FT008-01 | staging | امتناع | امتناع | - | correct_abstention |
| INC-FT009-01 | production | امتناع | امتناع | - | correct_abstention |
| INC-FT010-01 | production | امتناع | امتناع | - | correct_abstention |

### الحالات اللي فيها فرق

| الحادثة | التصنيف | التفسير |
| --- | --- | --- |
| INC-DECOY-01 | false_diagnosis | متوقع امتناع والنظام اختار FT001 بثقة 0.55 من 1 دليل. |
| INC-DECOY-02 | false_diagnosis | متوقع امتناع والنظام اختار FT001 بثقة 0.55 من 1 دليل. |
| INC-DECOY-04 | false_diagnosis | متوقع امتناع والنظام اختار FT003 بثقة 0.60 من 1 دليل. |
| INC-FT002-05 | incorrect_abstention | متوقع FT002 والنظام امتنع: مفيش أي دليل اتستخرج من المصادر، فمفيش فرضيات أصلًا. |

## ٦. حدود لازم تتقرا مع الأرقام

1. **الـcorpus صناعي ومتحيّز**: 33 حادثة كتبتها لتغطية الأنواع، مش عيّنة عشوائية من حوادث حقيقية. الأرقام اتجاهية.
2. **الأنواع غير المدعومة بتمتنع تلقائيًا**: FT004-FT010 ملهاش قواعد تصنيف ولا extractors، فمفيش أي دليل بيتستخرج منها. امتناعها صح، لكنه مش دليل على ذكاء سياسة الامتناع: نفس النتيجة كانت هتحصل مع أي نص مش مفهوم.
3. **فجوة تغطية حقيقية مؤجلة**: `INC-FT002-05` (اعتماد مفقود ظاهر في `ci_log`) النظام امتنع فيها. السبب إن مفيش extractor ولا قاعدة تصنيف لـ`module_not_found_error` من مصدر `ci_log` (CR003 مربوطة بـ`traceback` بس). الحادثة لسه `incorrect_abstention`، والإصلاح مؤجل كسبرنت مستقلة (شوف §٩).
4. **إسناد موضع الخطأ — اتصلح**: قبل كده في `INC-FT001-01` كان الـextractor بيسند الـ`KeyError` لآخر إطار مطلق، وده الإطار الداخلي في `os.py` مش إطار التطبيق، والفرق كان مسجّل في `key_evidence_missing`. اتصلح في §٩: الـextractor بقى ياخد آخر إطار تطبيقي جوّه نفس الـtraceback block.
5. **عتبة `min_score_to_select = 0.50` غير قابلة للوصول بالأوزان الحالية** (0.55 و0.60)، فالامتناع عمليًا بييجي من قاعدة الفجوة 0.15 بس. أي تعديل أوزان لازم يتقاس بالـgate.
6. **الثقة = الـscore مقرّب**، مش احتمال. جدول المعايرة وصفي.
7. **البوابة snapshot صارم**: أي فرق عن الـbaseline بيفشل، حتى لو كان تحسّن. التحديث بيبقى كوميت منفصل ومقصود، لأن corpus من 33 حادثة ممكن تغيير حادثة واحدة فيه ميبانش في المتوسطات.
8. **`pyproject.toml` بيقول `requires-python >= 3.10`** بعد `d22d653` (كان `>= 3.11` وقت Sprint 1C)، والاختبارات اتشغلت محليًا على 3.10 و3.11 و3.12.

## ٧. إثبات إن البوابة بتمسك انحدار

`tests/test_evaluation_gate.py` بيعمل mutation على **نسخة مؤقتة** من `rules.config.json` جوه `tmp_path`، وبيبني pipeline من النسخة دي، وبعدين يتأكد إن البوابة فشلت وسمّت الحادثة:

| التغيير المزروع | النتيجة |
| --- | --- |
| `min_gap_between_top_two`: 0.15 ← 0.04 | البوابة فشلت وسمّت `INC-ABST-03` (امتناع بقى تشخيص) |
| وزن FT003: 0.60 ← 0.40 | البوابة فشلت وسمّت `INC-FT003-01` والمقاييس اللي اتغيرت |

ملف `rules/rules.config.json` المتعقب ما بيتلمسش: الاختبار بيقارن محتواه قبل وبعد، وبيتحقق إن مجلد `rules/` فيه نفس الملفات.

## ٨. تأكيد نطاق

السبرنت ده مضاف بالكامل: `evaluation/` و`tests/test_evaluation_*.py` و`docs/EVALUATION_BASELINE.md`.
مفيش أي تعديل في `rules/rules.config.json` ولا في `taxonomy/taxonomy.yaml` ولا في `engine/` ولا `evidence/`
ولا `extractors/` ولا `pipeline.py` ولا `README.md`. مفيش push ومفيش merge.

الأساس ده هو المرجع اللي أي Sprint تالي (بما فيه تعديل الأوزان) هيتقاس عليه.

## ٩. تحديث الـbaseline بعد إصلاح إسناد `INC-FT001-01`

### المشكلة

`extractors/missing_env_extractor.py::_find_nearest_frame` كان بياخد **آخر** إطار
`File "...", line N` قبل الـ`KeyError`، من غير ما يفرّق بين إطار التطبيق وإطار
المكتبة. في `INC-FT001-01` الإطارات كانت:

```
/srv/app/main.py:18            ← إطار التطبيق اللي نادى os.environ["PORT"]
/usr/local/lib/python3.11/os.py:679   ← _Environ.__getitem__ (المكتبة اللي رمت)
KeyError: 'PORT'
```

فالموقع المسجّل كان `os.py:679` بدل `main.py:18`، والـcorpus بيطلب `main.py:18`.
نفس المنطق كان موجود في `extractors/missing_dependency_extractor.py::_find_location`.

### الإصلاح

1. **حصر الإطارات في الـtraceback block الأخير** قبل الخطأ، عشان اللوجات اللي فيها
   أكتر من traceback (زي `INC-FT001-07`) ميتجمعش فيها إطارات بلوكات سابقة.
2. **اختيار آخر إطار تطبيقي**، والحكم إن الإطار مكتبة ولا لأ بيتاخد من
   `extractors/frame_paths.py::is_library_frame` — دالة واحدة مشتركة بين
   `missing_env_extractor` و`missing_dependency_extractor`، فالقاعدة مش ممكن
   تتفرّع بينهم. القاعدة بتشتغل على **مكوّنات المسار** بعد توحيد الفواصل
   (`\` و`/`)، مش على نص المسار: مكوّن `site-packages` أو `dist-packages`، أو
   `lib`/`lib64` متبوع بمكوّن مطابق `^python(\d+(\.\d+)?)?t?$` (بيغطي
   `python3.11` و`python3.13t` بتاع البناء الـfree-threaded)، أو مكوّن
   `Python311`/`Python313t` متبوع بـ`Lib` على ويندوز، أو `Python.framework`
   على macOS، أو إطار مولّد (`<frozen>`/`<string>`) = مكتبة. لو كل الإطارات
   مكتبات، بيرجع لآخر إطار زي السلوك القديم بدل ما يسيب الموقع فاضي.
   المطابقة النصية القديمة (`/lib/python`) كانت بتغلط في تلات حالات: مسار ويندوز
   `C:\Python311\Lib\os.py` كان بيتحسب إطار تطبيق، ومجلد مشروع اسمه
   `lib/python_utils` كان بيتحسب مكتبة، و`python3.13t` مكانش معروف خالص.

**حدود مقصودة (P3)**: الاعتماديات المُضمَّنة جوه شجرة المشروع (vendored، زي
`vendor/` أو `third_party/`) بتتسجل **كإطار تطبيقي** زي الأول، لأنها كود
المشروع وبيتصلح منه. مفيش تغيير صامت هنا، والتمييز بينها وبين المكتبات
الخارجية محتاج قاعدة أسماء مجلدات، وهي نفس نوع الهشاشة اللي القاعدة دي بتتجنبه.

الإصلاح اتطبق في الـextractorين بنفس القاعدة، لأن العيب واحد. الـextractor التاني
(`missing_dependency`) مفيش حادثة في الـcorpus بتغيّر نتيجتها: الأثر الوحيد في
الـbaseline هو `INC-FT001-01` (شوف الفرق تحت)، فاتسجل كإصلاح وقائي مش كتغيير سلوك.

### فرق الـbaseline

الحقل الوحيد اللي اتغير في الـ33 حادثة:

```diff
 INC-FT001-01:
-  "key_evidence_missing": [
-    {"file": "/srv/app/main.py", "kind": "key_error", "line": 18, "source": "traceback"}
-  ]
+  "key_evidence_missing": []
```

مفيش أي تغيير في: `actual_outcome`، `actual_failure_type_id`، `actual_root_cause_label`،
`confidence`، `status`، `severity`، `classification`، `selected_evidence`، `top_candidate`،
`explanation`، ولا في `metrics`، ولا في `engine`، ولا في `corpus`.
الإثبات: مقارنة 561 حقل (33 حادثة × 17 حقل) قبل وبعد — فرق واحد بس.

### الاحتفاظ بالنسخة القديمة

الـbaseline القديم محفوظ زي ما هو في
`docs/baseline-archive/evaluation-baseline-before-inc-ft001-01-fix.json`، فأي رجوع
للخلف ممكن بـ`cp` من الملف ده على `evaluation/baseline.json` من غير git history.

### المؤجل: `INC-FT002-05` وقاعدة الخطوة `optional`

`INC-FT002-05` لسه `incorrect_abstention` عن قصد. الحل المباشر (extractor لـ
`module_not_found_error` من `ci_log` + قاعدة تصنيف CR008 + وزن تعزيز): لو
اتنفذ، المتوقع `FT002 / 0.55 / low` (تقدير من الأوزان والقواعد الحالية، مش
قياس)، ومتوقع كمان إنه يقلب `INC-DECOY-03` من `correct_abstention`
لـ`false_diagnosis`، لأن سجلها فيه `ModuleNotFoundError`
لخطوة معلّمة `optional` والـbuild كمّل بنجاح. القرار المتخذ: **مش مقبول** نكسب
`macro_f1` (0.8956 → 0.9003، +0.0047) على حساب False Positive جديد. الـ0.8956
مقاس في `evaluation/baseline.json`؛ والـ0.9003 و+0.0047 **تقدير** من الأوزان
والقواعد، مش قياس.

الحكم المسجّل للمستقبل: **فشل خطوة معلّمة `optional` يعتبر سببًا للامتناع** طالما
فشلها مش مؤثر على تشغيل التطبيق، مع مراعاة أي أدلة مستقلة تانية في نفس الحادثة.
أي سبرنت مستقبلي لـ`INC-FT002-05` لازم يحافظ على `INC-DECOY-03` امتناع صحيح،
وإلا الـgate هيفشل عن حق.

## ١٠. الانتقال بعد Sprint 6 (KeyError attribution) — **اتطبّق في كوميت منفصل**

الـbaseline اتحدّث في كوميت منفصل بموافقة صريحة، بعد ما كان القسم ده بيوثّق فرقًا متوقعًا بس.

- النسخة القديمة: `2f71b32b19209d9b7bc1e100451ce39dfc537642353f986c763b27b061be4a8d`، متأرشفة بايت-ببايت في `docs/baseline-archive/evaluation-baseline-before-sprint6.json` (نفس الهاش).
- النسخة الجديدة: `142d54c21c2e6d661970f66945ebcc5f279ae5c5ebf9a8a94c372741ab6d3fe4` (47,166 بايت).
- الطريقة: مقارنة حقل-بحقل بين المؤرشف ومخرج المحرك الحالي، واستبدال المتغيّر فقط. مفيش استخدام لـ`--write-baseline`، والملف الناتج مطابق بايت-ببايت لمخرَج `serialize_payload(current_payload())`، يعني مفيش تحرير يدوي جوّاه.
- `python -m evaluation.gate` بقى بيطلع صفر فروق.

**السبب:** `KeyError` بقى بيتطلب دليل إسناد (`lookup_kind`) وسياق إيجابي (`context_kind`)، وسطر `.env` المحذوف (`CR002`) بقى مش قادر يصدر FT001 لوحده. التفاصيل في `docs/adr/0014-sprint6-keyerror-attribution.md`.

**الفرق المقاس (124 فرق، 10 حوادث):**

| الحادثة | قبل | بعد | السبب |
| --- | --- | --- | --- |
| INC-DECOY-01 | FT001 0.55 | امتناع | CR002 بقى مش مؤهل (مفيش KeyError في الحادثة) |
| INC-DECOY-02 | FT001 0.55 | امتناع | echo من اختبار ناجح → `test_passed_echo` |
| INC-FT001-01 | FT001 0.55 | امتناع | traceback بدون علامة إنهاء → `unknown` |
| INC-FT001-04 | FT001 0.90 | امتناع | traceback بدون علامة + CR002 مش مؤهل |
| INC-FT001-05 | FT001 0.55 | امتناع | نفس السبب |
| INC-FT001-06 | FT001 0.90 | FT001 0.55 | دليل الـdocker بقى `unknown` (مفيش علامة)، فضل دليل الـCI |
| INC-FT001-07 | FT001 0.90 | امتناع | traceback بدون علامة |
| INC-FT001-08 | FT001 0.55 | امتناع | traceback بدون علامة |
| INC-FT001-02 | FT001 0.55 | FT001 0.55 | القرار زي ما هو؛ الدليل المختار و`top_candidate` اتغيروا |
| INC-FT001-03 | FT001 0.55 | FT001 0.55 | القرار زي ما هو؛ الدليل المختار و`top_candidate` اتغيروا |

**هوية القواعد:** `rules-config-v1` → `rules-config-v2` (حقل واحد إضافي في الفرق).

**المقاييس المتوقعة:** macro_f1 0.8956 → 0.7812، false_diagnosis_rate 0.2000 → 0.0667، incorrect_abstention_rate 0.0556 → 0.3333، correct_abstention_rate 0.8000 → 0.9333. FT001: precision 1.00، recall 0.375، F1 0.5455. FT002 وFT003 بلا تغيير.

**الـ23 حادثة الباقية:** صفر تغيير في أي حقل (25 من 33 نفس القرار، و23 صفر تغيير كامل).

**الإجراء اللي اتعمل:** أرشفة النسخة القديمة في `docs/baseline-archive/` + كوميت baseline منفصل بموافقة صريحة، وبعده `python -m evaluation.gate` أخضر. الاعتماد النهائي لـSprint 6 لسه بمراجعة مستقلة، والقسم ده بيسجّل الانتقال التقني بس.

## Baseline transition: FT011 container OOM (rules-config-v4)

- Added INC-FT011-01 (diagnose) and INC-FT011-02 (abstain), both real Docker 29.10.0 recordings.
- The 33 earlier incidents are unchanged; aggregate metrics moved only because of the two new cases.
- Old sha256: `ae5f12e32fcf1d235d05ff6390f629ecf4d348268ad6a953b2cfb04a26efebbf`, archived in `docs/baseline-archive/evaluation-baseline-before-docker-oom.json`.
- New sha256: `804cf913016245fd2d3442d7944a8544ae235a1fade7bffbc7e5bfd5c48adc4e`.

## Baseline transition: Kubernetes OOMKilled (rules-config-v5)

- Added INC-FT011-03 (diagnose) and INC-FT011-04 (abstain), recorded on a kind v1.32.2 lab cluster.
- Earlier incidents are unchanged.
- Old sha256: `804cf913016245fd2d3442d7944a8544ae235a1fade7bffbc7e5bfd5c48adc4e`, archived in `docs/baseline-archive/evaluation-baseline-before-k8s-oom.json`.
- New sha256: `1dad88f594370de62701ec4611cdb15146b9486c9899822b015a3110be4730eb`.

## Baseline transition: Kubernetes causes (rules-config-v6)

- Added INC-FT012-01, INC-FT013-01, INC-FT003-05 and INC-DECOY-05, recorded on a kind lab cluster.
- Earlier incidents are unchanged.
- Old sha256: `1dad88f594370de62701ec4611cdb15146b9486c9899822b015a3110be4730eb`, archived in `docs/baseline-archive/evaluation-baseline-before-k8s-causes.json`.
- New sha256: `e0a67b520a52b2649497aa4a6c052ae50fa178ea71756b194c199f194158738a`.

## Baseline transition: pod crash env proof (ADR 0017)

- Added INC-FT001-09, recorded on a kind lab cluster. Earlier incidents are unchanged.
- Old sha256: `e0a67b520a52b2649497aa4a6c052ae50fa178ea71756b194c199f194158738a`, archived in `docs/baseline-archive/evaluation-baseline-before-env-crash.json`.
- New sha256: `485bf5fa1fc3402bc98fe0558d4fc5619a5ca297e847e9e756cf528d9b320f9c`.

## Baseline transition: five Kubernetes causes (rules-config-v7)

- Added five diagnose and two decoy incidents recorded on kind. Earlier incidents are unchanged.
- Old sha256: `485bf5fa1fc3402bc98fe0558d4fc5619a5ca297e847e9e756cf528d9b320f9c`, archived in `docs/baseline-archive/evaluation-baseline-before-k8s-five.json`.
- New sha256: `a0e91f1236977c10bb80996380e2124033d5aa608ed6613f97c85edad11b93cb`.

## Baseline transition: Node/Java/Go language logs (rules-config-v8)

- Added 11 diagnose incidents recorded on kind by `lab/k8s_lang.sh`:
  INC-FT002-07/08, INC-FT003-06/07/08, INC-FT009-03/04/05, INC-FT010-03/04/05.
  Corpus 49 -> 60 incidents.
- Earlier incident outcomes are unchanged; FT003 selected-evidence data gains
  `language`/`pod_crash_required` fields.
- Correct diagnosis 23 -> 34; incorrect abstention rate 0.2069 -> 0.15;
  false diagnosis unchanged at zero.
- Old sha256: `a0e91f1236977c10bb80996380e2124033d5aa608ed6613f97c85edad11b93cb`, archived in
  `docs/baseline-archive/evaluation-baseline-before-language-logs.json`.
- New sha256: `b6afaf62a95f46803fdac8a17ca90d77102a51a2664a47a8bd6e4f477e563e0c`.

## Baseline transition: Node/Java/Go missing env (rules-config-v9)

- Added INC-FT001-10/11/12, recorded on kind by `lab/k8s_lang.sh`.
  Corpus 60 -> 63 incidents.
- Earlier incident outcomes are unchanged.
- Correct diagnosis 34 -> 37; incorrect abstention rate 0.15 -> 0.1395;
  FT001 recall 0.4444 -> 0.5833; false diagnosis unchanged at zero.
- Old sha256: `b6afaf62a95f46803fdac8a17ca90d77102a51a2664a47a8bd6e4f477e563e0c`, archived in
  `docs/baseline-archive/evaluation-baseline-before-language-missing-env.json`.
- New sha256: `8259692edcbedd0a386de9a4f3603feb8c46112a7392478caca2dcad9690b259`.

## Baseline transition: FT004/FT008 (rules-config-v10)

INC-FT004-02/03 and INC-FT008-02 added from real recordings (corpus 63 -> 66); INC-FT004-01 and INC-FT008-01 flipped from abstain to diagnose. Old sha256: 8259692edcbedd0a386de9a4f3603feb8c46112a7392478caca2dcad9690b259. New sha256: 8259692edcbedd0a386de9a4f3603feb8c46112a7392478caca2dcad9690b259.

## Baseline transition: FT004/FT008 (rules-config-v10)

INC-FT004-02/03 and INC-FT008-02 added from real recordings (corpus 63 -> 66); INC-FT004-01 and INC-FT008-01 flipped from abstain to diagnose. Old sha256: 8259692edcbedd0a386de9a4f3603feb8c46112a7392478caca2dcad9690b259. New sha256: 8259692edcbedd0a386de9a4f3603feb8c46112a7392478caca2dcad9690b259.

## Baseline transition: FT006 test_output (rules-config-v11)

INC-FT006-02..05 added from real pytest recordings (corpus 66 -> 70); INC-FT006-01 flipped and relabeled to test_output. FT006 diagnoses from test_output only. Old sha256: f49520c66ea78f1c017a3709185f10578fa54b3d872ba16795e245349ccfdbe7. New sha256: 57641794ca85bac15ed2bba2e71d17f39542a06dc4cbd6b0de84a8f77e1bfaa7.

## Baseline transition: FT005 narrow docker build (rules-config-v12)

INC-FT005-02..05 added from real docker build recordings (corpus 70 -> 74); INC-FT005-01 flipped. Old sha256: 57641794ca85bac15ed2bba2e71d17f39542a06dc4cbd6b0de84a8f77e1bfaa7. New sha256: c529a98ca82e9726103e7de2caad506798731c982f71b00c340ac670b5d63fdd.
