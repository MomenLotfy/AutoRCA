# ADR-0007: تغطية الحاويات بالـABCs بدل الأنواع المدمجة

- **التاريخ:** 19 ديسمبر 2026
- **الحالة:** معتمد ومنفَّذ
- **المرحلة:** 3
- **يخص:** `redaction/logging_filter.py`

## السياق

التنقية كانت بتشتغل على `dict`/`list`/`tuple`/`set` بس. `MappingProxyType` مش
`dict`، فكان بيتعامل ككائن مخصص ويتطبع خام، وكذلك subclasses الحاويات
(`namedtuple`، subclasses الـ`set`).

## القرار

التنقية بتشتغل على `collections.abc.Mapping`/`Sequence`/`Set`، وإعادة البناء
بتحاول ترجّع نفس النوع والترتيب.

## البدائل

- إضافة الأنواع الناقصة واحدة واحدة: مرفوض، كل حاوية جديدة هتفتح نفس الثقب.
- تحويل كل حاوية لـ`dict`/`list`: مرفوض، بيغيّر النوع اللي الفورماتير الخارجي
  بيشوفه.

## النتيجة

`MappingProxyType` و`namedtuple` وsubclasses الـ`set` بقوا بيتنقّوا ويرجعوا
بنوعهم. الحاويات اللي نوعها غريب وإعادة بنائها فشلت بترجع حاوية مدمجة من نفس
العائلة (موثّق في TD-007).

## الأدلة

- `redaction/logging_filter.py` (استيراد `Mapping`/`Sequence`/`Set` ودوال
  `_rebuild_*`).
- `tests/test_redaction_logging_nonstr_extra.py::test_mapping_proxy_values_are_redacted_and_keep_their_type`،
  `::test_namedtuple_keeps_its_type_and_fields`، `::test_set_subclass_keeps_its_type`.
- الكوميتات `b892fa4` و`0d1e723`.
