# قرارات معمارية (ADR)

كل قرار هنا اتاخد في المشروع، ومسجّل بصيغة قصيرة: السياق، القرار، البدائل،
النتيجة، والأدلة. قاعدة السجل: كل قرار لازم يكون له أثر في المستودع أو في
تاريخه (كوميت، اختبار، TD-007، أو توثيق). القرار اللي مفيش له أثر ما يتسجلش.

| # | القرار | الحالة |
| --- | --- | --- |
| [0001](0001-optional-step-failure-is-an-abstention-cause.md) | فشل الخطوة المعلّمة `optional` سبب للامتناع | معتمد |
| [0002](0002-defer-inc-ft002-05.md) | تأجيل `INC-FT002-05` لسبرنت مستقل | معتمد، مؤجل |
| [0003](0003-no-f1-trade-on-decoy-03.md) | `INC-DECOY-03` ما يتحوّلش لـfalse positive عشان F1 | معتمد |
| [0004](0004-single-field-baseline-change-inc-ft001-01.md) | تغيير حقل واحد في الـbaseline بموافقة وأرشفة | معتمد |
| [0005](0005-frame-path-component-heuristic.md) | الـheuristic على مكوّنات المسار | معتمد |
| [0006](0006-standard-record-keys-from-logging.md) | مفاتيح السجل القياسية من رفض `logging` نفسه | معتمد |
| [0007](0007-container-coverage-via-abcs.md) | تغطية الحاويات بالـABCs | معتمد |
| [0008](0008-circular-reference-marker.md) | المرجع الدائري يتحوّل لعلامة | معتمد |
| [0009](0009-unreadable-container-marker.md) | حاوية غير صالحة تتحوّل لعلامة | معتمد |
| [0010](0010-preserve-container-type-and-order.md) | الحفاظ على نوع الحاوية وترتيبها | معتمد |
| [0011](0011-never-mutate-caller-object.md) | ممنوع تعديل كائن المستدعي | معتمد |
| [0012](0012-logging-cost-accepted-temporarily.md) | تكلفة التنقية مقبولة مؤقتًا | معتمد مؤقتًا |
| [0013](0013-local-merge-policy.md) | سياسة الدمج: محلي، `--no-ff`، مراجعة قبل كل دمج | معتمد |
| [0015](0015-sprint7-abstention-contract.md) | عقد الامتناع: قرار صريح، كفاية منفصلة، ودليل معاكس | معتمد |
| [0016](0016-sprint8-reliability.md) | موثوقية Sprint 8: ميزانية زمن، إيقاف نظيف، عقد دليل | معتمد |
