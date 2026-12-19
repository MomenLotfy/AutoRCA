# ADR-0010: الحفاظ على نوع الحاوية وترتيبها

- **التاريخ:** 19 ديسمبر 2026
- **الحالة:** معتمد ومنفَّذ
- **المرحلة:** 3
- **يخص:** `redaction/logging_filter.py`

## السياق

الفورماتير الخارجي بيشوف قيمة `msg`/`extra` زي ما هي. تحويل `dict` لـ`list`
أو `bytes` لـ`str` بيغيّر شكل السطر عند أي فورماتير، و`namedtuple` كان بيرجع
`list` وsubclass الـ`set` كان بيرجع `list` في مراجعة سابقة.

## القرار

التنقية بترجّع نفس النوع: `dict` يفضل `dict`، `bytes` يفضل `bytes`،
`bytearray` يفضل `bytearray`، `OrderedDict` يفضل `OrderedDict` بنفس الترتيب،
`namedtuple` يفضل `namedtuple` بنفس الحقول، وsubclass الـ`set` يفضل subclass.

## البدائل

- الرجوع لنوع مدمج دايًما: مرفوض، بيغيّر سلوك أي فورماتير خارجي.
- تحويل كل حاجة لنص: مرفوض، نفس السبب.

## النتيجة

مفيش تغيير صامت في النوع أو الترتيب للحالات الشائعة، والاستثناءات (نوع غريب
إعادة بنائه فشلت، مرجع دائري) موثقة في TD-007.

## الأدلة

- `redaction/logging_filter.py` (`_rebuild_mapping`، `_rebuild_tuple`،
  `_rebuild_sequence`، `_rebuild_set`).
- `tests/test_redaction_logging_nonstr_extra.py`: اختبارات `dict`/`bytes`/
  `bytearray`/`namedtuple`/`set subclass`/`OrderedDict`.
- الكوميتات `60a5e47`، `b892fa4`، `0d1e723`.
