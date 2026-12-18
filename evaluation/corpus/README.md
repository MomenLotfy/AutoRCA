# Corpus الحوادث المُعنوَن

كل حادثة في مجلد باسم معرّفها، جوه `incidents/`. المجلد فيه:

- `incident.json`: بيانات الحادثة والـground truth.
- ملف نصي لكل مصدر (`traceback.txt` و`docker_output.txt` و`git_diff.txt` و`ci_log.txt`)، وده اللي بيدخل زي ما هو في `PipelineInput.sources`.

## حقول `incident.json`

| الحقل | معناه |
| --- | --- |
| `schema_version` | دايمًا `1` |
| `id` | معرّف ثابت زي `INC-FT001-01`، ولازم يطابق اسم المجلد |
| `description` | جملة واحدة عن الحادثة بلغة تشغيل، مش وصف للـfixture |
| `environment` | `local` أو `staging` أو `production` |
| `sources` | خريطة: اسم المصدر ← اسم الملف النسبي |
| `expected.outcome` | `diagnose` أو `abstain` |
| `expected.failure_type` | `FTxxx` لما `outcome = diagnose`، و`null` لما `abstain` |
| `expected.root_cause_label` | اختياري: اسم الفرضية المتوقعة |
| `expected.key_evidence` | قائمة (source وkind وfile/line) لازم تكون موجودة في الأدلة المستخرجة |
| `rationale` | ليه ده هو الـground truth، ومن فين الحادثة اتت |
| `tags` | وسوم للتقارير: `supported` و`decoy` و`unsupported` و`genuine_abstention` |

## قواعد إلزامية

- `expected.outcome = abstain` معناه إن الحادثة **ملهاش عطل** أو إن النظام **مش قادر** يسميه. أي `selected` في الحالة دي بيتحسب false diagnosis.
- الامتناع قرار مستقل: ممنوع `expected.failure_type` مع `abstain`، وممنوع `key_evidence` معاه.
- كل نوع غير مدعوم في الـtaxonomy (`status: planned`) لازم يكون له حادثة `abstain` موسومة بمعرّفه بحروف صغيرة (`ft004` مثلًا)، عشان نقدر نقيس false diagnosis عليه.
- كل نوع مدعوم (`status: implemented`) لازم يكون له حادثة `diagnose` واحدة على الأقل.
- الحد الأدنى 30 حادثة، والتحقق كله في `evaluation/corpus.py` و`tests/test_evaluation_corpus.py`.

## إضافة حادثة جديدة

1. اعمل مجلد بالمعرّف الجديد (المعرّفات مبتتغيرش بعد كده، لأنها بتظهر في الـbaseline).
2. اكتب `incident.json` والملفات النصية.
3. شغّل `python -m pytest tests/test_evaluation_corpus.py -q`.
4. لو الحادثة بتغيّر النتيجة المتوقعة عن الـbaseline المسجّل، ده تغيير مقصود لازم يظهر في مراجعة منفصلة مع تحديث الـbaseline.
