# ADR-0015: عقد الامتناع — قرار صريح، كفاية منفصلة، ودليل معاكس

- **التاريخ:** 22 ديسمبر 2026
- **الحالة:** منفَّذ، بانتظار المراجعة المستقلة
- **المرحلة:** Sprint 7 — Phase 1
- **يخص:** `engine/decision.py`، `engine/rule_engine.py`، `evidence/evidence_builder.py`،
  `pipeline.py`، `cli/main.py`، `web_app.py`، `reporting/incident_report_renderer.py`

## السياق

قبل Sprint 7 كان الامتناع مجرد *غياب* فرضية بحالة `selected`
(`pipeline.py` القديم). النتيجة إن أربع حالات مختلفة كانت بتطلع نفس المخرَج:
مفيش دليل أصلًا، نوع عطل خارج التصنيف، دليل ناقص الشرط، وفشل استخلاص. كلهم
كانوا "No matching evidence found" أو جملة عامة، والقرار ما كانش قابل للقراءة
آليًا. وكمان: أي دليل أساسي واحد (0.55/0.60) كان بيكفي للاختيار لأن عتبة
0.50 أقل من كل الأوزان، ومفيش دليل معاكس ممكن يخصم من فرضية.

## القرار 1: قرار واحد صريح بأربع حالات

`engine/decision.py` بيعرّف `Decision` بحالة واحدة من:

| status | معناها | exit code |
| --- | --- | --- |
| `diagnosed` | فيه سبب جذري مقبول | 0 |
| `analysis_failed` | التحليل نفسه ما اكتملش بأمان | 1 |
| `abstained` | التحليل اكتمل، النوع مدعوم، والدليل مش كافي | 2 |
| `unsupported` | المدخل نفسه مش مدعوم (منصة أو نوع عطل خارج التصنيف) | 3 |

كل قرار غير `diagnosed` لازم يحمل `reason_code` من مجموعة مغلقة:
`NO_MATCHING_EVIDENCE`, `INSUFFICIENT_EVIDENCE`, `AMBIGUOUS_EVIDENCE`,
`CONFLICTING_EVIDENCE`, `INCOMPLETE_ANALYSIS`, `UNSUPPORTED_FAILURE_TYPE`,
`UNSUPPORTED_PLATFORM`, `ANALYSIS_ERROR`. `Decision.__post_init__` بيرفض أي
توليفة غير متسقة.

**قرار المالك:** نوع عطل خارج التصنيف بيتسجّل كـ`status=unsupported` +
`reason=UNSUPPORTED_FAILURE_TYPE` (exit 3)، زي المنصة غير المدعومة بالظبط.
الامتناع (`status=abstained`, exit 2) محجوز للحالة اللي النوع فيها مدعوم
والدليل ناقص أو متعارض أو غامض. الفصل ده مقصود: المستدعي بيفرّق بين
"مدخلنا مش بيفهمه" و"فهمناه وما قدرناش نحكم".

## القرار 2: الكفاية منفصلة عن الوجود وعن الترتيب

`rules.config.json` بقى فيه `sufficiency_policy` لكل فرضية:

```json
"defaults": { "min_supporting_evidence": 1, "requires_proven_context": false,
              "min_negative_weight_ratio": 1.0 },
"per_hypothesis": { "RC_missing_env": { "min_supporting_evidence": 1,
                                        "requires_proven_context": true }, ... }
```

`RuleEngine.decide` بيرتّب الأول (`build_hypotheses` زي ما هو)، وبعدين بيتحقق
من الكفاية: عدد الأدلة المؤيدة المستقلة، وشرط السياق المُثبت لـ`RC_missing_env`.
الدرجة العالية ما بتعديش الكفاية — فيه اختبار مخصص لكده.

## القرار 3: السياق المجهول يفضل مجهول

مفيش أي استنتاج إنتاج من شكل المصدر أو اسم المتغير. `CR001/CR006/CR007`
شرطها لسه `context_kind in (production, test_failed)`، والـ`sufficiency_policy`
بتضيف تحقق تاني مستقل لنفس الشرط. الحالات `INC-FT001-01/04/05/07/08` لسه
امتناع، ومحمية باختبار صريح.

## القرار 4: الدليل المعاكس بقى حقيقي

- `rules.config.json` فيه `contradiction_rules` (دلوقتي `CT001` واحدة).
- الدليل المعاكس بيتولد في `EvidenceBuilder._build_contradicting_evidence`
  بنفس تحقق الشروط، وبيحمل: `polarity="contradicts"`, `target_hypothesis_id`,
  `classification_rule_id`, `weight`, و`observation_id` (إسناد للمصدر).
- `schemas/evidence.schema.json`: `failure_type_id` بقى nullable، و
  `classification_rule_id` بقى `^(CR|CT)[0-9]+$`، و`polarity` /
  `target_hypothesis_id` / `weight` اتضافوا كخصائص.
- الدليل المعاكس **مش** نوع فشل، ومش بيصدر تشخيص لوحده، ومفيش خصم أعمى:
  التناقض حاسم بس لو `weight >= min_negative_weight_ratio × score` بتاع
  الفرضية. أقل من كده بيتسجّل ولا بيقلبش القرار.

## القرار 5: `INC-DECOY-04` حالة عدائية مش استثناء

الحادثة فيها `EADDRINUSE` بعدها `retrying on 8081` ثم `listening on 8081`:
`PortConflictDockerExtractor` بقى بيصدر observation جديدة
(`port_conflict_recovery`)، و`CT001` بتحولها لدليل معاكس لـ`RC_port_conflict`.
النتيجة: امتناع بـ`CONFLICTING_EVIDENCE` بدل `false_diagnosis`. الـcorpus
والتوقعات ما اتلمسوش، وFT003 لسه بيتشخّص في الأربع حوادث بتاعته (اختبار صريح).

## القرار 6: الترتيب مش إثبات

لما مرشحين فوق العتبة والفرق أقل من `min_gap_between_top_two`، القرار
`AMBIGUOUS_EVIDENCE` مع إرجاع المرشحين مرتبين. مفيش معايرة ثقة ومفيش
تغيير أوزان.

## القرار 7: عقد واحد على كل الواجهات

- CLI: 0 تشخيص، 1 فشل تحليل، 2 امتناع، 3 منصة غير مدعومة.
- Web: `deterministic` بقى فيه `status`, `reason_code`, `explanation`,
  `candidates`, `evidence_summary`, `extraction_failures`، مع `root_cause`
  (`null` لما مفيش تشخيص) و`evidence`.

  | الحالة | HTTP |
  | --- | --- |
  | diagnosed | 200 |
  | abstained | 200 |
  | unsupported (منصة أو نوع عطل خارج التصنيف) | 200 |
  | طلب غير صالح أو ناقص أو malformed | 400 |
  | analysis_failed أو فشل داخلي غير متوقع | 500 |

  التلاتة الأولى تحليل مكتمل، مش فشل طلب — فمفيش تحويل للامتناع أو
  لعدم الدعم لخطأ HTTP. الـ400 للطلب نفسه، والـ500 لما التحليل ما يقدرش
  يكتمل. العقد ده مثبَّت بـ6 اختبارات API في `tests/test_abstention_contract.py`.
- التقرير النصي: عنوان صريح لكل `reason_code` بدل الجملة العامة، وقائمة
  الـextractors اللي فشلت.

## عزل فشل الاستخلاص

`pipeline._run_extraction` بقى بيلف كل extractor في `try/except`، بيسجّل
`ExtractionFailure(extractor_id, source, error_type, message)`، وبيكمّل
الباقي. لو كل الـextractors وقعت: `analysis_failed` + exit 1. فشل جزئي مع
دليل ناقص: `INCOMPLETE_ANALYSIS`. مفيش تحويل صامت لفشل استخلاص لنتيجة
فاضية ناجحة.

## الأثر على الـgate

`rules_config_id` بقى `rules-config-v3`، و`INC-DECOY-04` بقت امتناع صحيح.
الـbaseline ما اتلمسش (ممنوع في هذه المرحلة)، فالـgate بقى أحمر بفروق
مقصودة ومحصورة — كل فرق متسجّل في تقرير Phase E.

## خارج النطاق

- تعديل الـcorpus أو الـbaseline أو التوقعات التاريخية.
- معايرة الثقة (13 تشخيص على 4 فئات — العينة أصغر من إن تعاير).
- تشخيص متعدد الأسباب الجذرية.
- قواعد للأنواع السبعة غير المدعومة.
