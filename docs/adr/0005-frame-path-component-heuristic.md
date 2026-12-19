# ADR-0005: الـheuristic على مكوّنات المسار لنص الاستثناء

- **التاريخ:** 19 ديسمبر 2026
- **الحالة:** معتمد ومنفَّذ
- **المرحلة:** 2، 2ب، 2ج
- **يخص:** `extractors/frame_paths.py`

## السياق

الحكم «الإطار ده مكتبة ولا تطبيق» كان مطابقة نصية على المسار (`/lib/python`)،
وغلط في تلات حالات: مسار ويندوز `C:\Python311\Lib\os.py` اتحسب تطبيق،
ومجلد مشروع اسمه `lib/python_utils` اتحسب مكتبة، و`python3.13t` مكانش معروف.

## القرار

الحكم بقى على مكوّنات المسار بعد توحيد الفواصل (`\` و`/`): مكوّن
`site-packages`/`dist-packages`، أو `lib`/`lib64` متبوع بمكوّن مطابق
`^python(\d+(\.\d+)?)?t?$`، أو `Python311`/`Python313t` متبوع بـ`Lib` على
ويندوز، أو `Python.framework` على macOS، أو إطار مولّد. دالة واحدة مشتركة
(`is_library_frame`) للـextractorين، فالقاعدة ما تتفرّعش بينهم.

## البدائل

- تكرار القاعدة في كل extractor: مرفوض، بيسمح بانحراف بينهم.
- الاعتماد على `site-packages` بس: مرفوض، بيسيب إطارات stdlib تتسجل كتطبيق.

## النتيجة

الحالات التلاتة اتقفلت، والاعتماديات المُضمَّنة (vendored) بتتسجل إطار تطبيقي
عن قصد (حد P3 موثّق)، ومفيش تغيير في الـbaseline غير حقل `INC-FT001-01`.

## الأدلة

- `extractors/frame_paths.py`، `extractors/missing_env_extractor.py`،
  `extractors/missing_dependency_extractor.py`.
- `tests/test_key_error_frame_location.py`.
- الكوميتات `8221c87`، `9965292`، `ea4a636`.
- `docs/EVALUATION_BASELINE.md` §٩ (الإصلاح والحدود المقصودة).
