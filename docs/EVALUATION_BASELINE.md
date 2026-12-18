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
3. **فجوة تغطية حقيقية**: `INC-FT002-05` (اعتماد مفقود ظاهر في `ci_log`) النظام امتنع فيها. السبب إن قاعدة التصنيف CR003 مربوطة بمصدر `traceback` بس، فـ`module_not_found_error` في `ci_log` مش بيتحول لدليل. الحادثة اتسجلت زي ما هي، والإصلاح بره نطاق السبرنت.
4. **إسناد موضع الخطأ**: في `INC-FT001-01` الـextractor بيسند الـ`KeyError` لأقرب إطار سابق، وده الإطار الداخلي في `os.py` مش إطار التطبيق. الحادثة محفوظة بتوقع إطار التطبيق، والفرق مسجّل في `key_evidence_missing` كدليل على السلوك ده.
5. **عتبة `min_score_to_select = 0.50` غير قابلة للوصول بالأوزان الحالية** (0.55 و0.60)، فالامتناع عمليًا بييجي من قاعدة الفجوة 0.15 بس. أي تعديل أوزان لازم يتقاس بالـgate.
6. **الثقة = الـscore مقرّب**، مش احتمال. جدول المعايرة وصفي.
7. **البوابة snapshot صارم**: أي فرق عن الـbaseline بيفشل، حتى لو كان تحسّن. التحديث بيبقى كوميت منفصل ومقصود، لأن corpus من 33 حادثة ممكن تغيير حادثة واحدة فيه ميبانش في المتوسطات.
8. **`pyproject.toml` بيقول `requires-python >= 3.11`**، لكن الاختبارات اتشغلت محليًا على 3.10 و3.11 و3.12. لم يُعدّل الملف في السبرنت.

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
