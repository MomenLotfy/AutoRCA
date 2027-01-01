# AutoRCA — الوصول الآمن للملفات (Sprint 5)

هذه الوثيقة تصف ما هو **مطبّق ومُختبر** في هذه النسخة، وما لا تضمنه. أي عبارة
هنا تقابلها اختبار في `tests/`؛ ما لا يقابله اختبار مكتوب هنا كحدّ، لا كضمانة.

## 1. نقطة قراءة واحدة

كل قراءة ملف في الأداة تمر على `access.AccessPolicy`:

- الواجهة العامة خمس دوال فقط: `from_roots`، `roots`، `root_for`، `open_text`،
  `open_dir`. لا توجد `contains()` ولا `open_text_in()`.
- `open_text` ترجع `AuthorizedFile` فيه `fd` مفتوح و`stat` مقروء من نفس الـfd
  والمحتوى مقروءًا من نفس الـfd. `open_dir` ترجع `AuthorizedDir` (تُستخدم للمستودع؛ مفيش قيد نوعي جوّه الدالة).
- الكائنان لا يمكن بناؤهما خارج الوحدة بالطريقة العادية (علامة داخلية).
  **هذا حاجز ضد الاستخدام بالغلط، لا حد أمني**: من يملك صلاحية الكتابة في
  المستودع يستطيع استيراد `_ISSUER_TOKEN` من `access.types` وبناء الكائن
  بنفسه. الحد الحقيقي هو مراجعة الـdiff واختبار الحدود البنيوي.
- الـcollectors تأخذ الكائن لا المسار: `FileCollector.collect(AuthorizedFile)`
  و`GitCollector(AuthorizedDir)`.
- المحرك الحتمي لا يعرف شيئًا عن هذا كله: مدخله `Dict[str, str]` كما كان.
- `tests/test_access_boundary.py` يفحص كل ملفات `.py` ويفشل على أشكال الفتح
  والقراءة والتشغيل المعروفة خارج قائمة مسموحة صريحة: `open`, `io.open`,
  `codecs.open`, أي `X.open`, `Path.read_text/read_bytes/iterdir/glob/rglob`,
  `os.open/read/scandir/listdir/walk/stat/lstat/popen/readlink/fdopen/system`,
  `shutil.copyfile/copy/copy2/copyfileobj/copytree/move/rmtree`, `glob.glob/iglob`,
  `fileinput.input/FileInput`, `mmap.mmap`, `subprocess.run/Popen/check_output/call/check_call/getoutput/getstatusoutput`،
  و`from <module> import <name>` للأسماء دي. الاختبار بيفحص الفاحص نفسه على
  الأشكال المعروفة، ويثبت أن `engine/`, `extractors/`, `evidence/`, `rules/`,
  `pipeline.py` لا تعرف `access`.

## 2. الجذور

- الجذور إلزامية في الويب وفي الـCLI. لا توجد حالة «بلا جذور = مسموح».
- CLI: `--allow-root PATH` قابل للتكرار. الافتراضي هو `--repo` نفسه فقط.
  `--print-roots` يطبع الجذور المحلولة ويخرج. الجذور والسقف يظهران أيضًا في
  سطر بدء التشغيل.
- Web: `AUTORCA_ALLOWED_ROOTS` (مفصولة بـ`:`). الخادم يرفض البدء بلا جذور،
  حتى على loopback.
- الجذر يُخزَّن بمساره الحقيقي (realpath)، ويُفتح مرة واحدة عند البناء بـ
  `O_DIRECTORY|O_NOFOLLOW`.
- لا توجد نقطة `GET /api/roots`، ولا تُعرض الجذور في أي HTML غير محمي.

## 3. كيف يُفتح مسار

1. تطبيع نصي: رفض الفاضي، النسبي، ما يبدأ بـ`-`، `\x00`، الأطول من 4096، وأي
   مكوّن `..` أو `.` أو فارغ. `.env` مسموح (النقطة في أول المكوّن ليست مشكلة).
2. اختيار أطول جذر يطابق المسار على حدود مكوّن كامل.
3. حل مكوّن بمكوّن من fd الجذر: كل مكوّن بـ`O_NOFOLLOW`، والمكوّن الأخير
   `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` (الأخير يمنع تعليق الفتح على FIFO).
4. `fstat` على الـfd: لازم ملف عادي (`S_ISREG`)، نفس الجهاز، `st_nlink == 1`،
   والحجم لا يتجاوز السقف.
5. القراءة من نفس الـfd بسقف فعلي: تُقرأ بايتات حتى `max_bytes + 1`، وأي زيادة
   ترفع `ResourceTooLarge`. **الحجم لا يُحدد بـ`st_size`**: ملف بـ`st_size = 0`
   ومحتواه أكبر من السقف يُرفض بالقراءة (مُختبر على procfs).

`Path.resolve()` ليست ضمانة أمنية هنا، ولا يوجد فحص-ثم-فتح بالاسم.

## 4. Hard links وsymlinks

- `st_nlink != 1` مرفوض **بلا استثناء**. لا يوجد إعداد أو معامل يتجاوز ذلك.
- أي symlink في أي مكوّن مرفوض (`ELOOP` أو `ENOTDIR` داخليًا).
- `.git` كـsymlink مرفوض في الـgit collector.

## 5. حدود الحجم

| | القيمة |
| --- | --- |
| الافتراضي | 8 MB لكل مصدر |
| Web | `AUTORCA_MAX_FILE_BYTES` |
| CLI | `--max-file-bytes` ثم `AUTORCA_MAX_FILE_BYTES` ثم 8 MB |
| السقف الصلب | 64 MB — القيمة الأكبر تُرفض، لا تُقص |

## 6. التوكن (الويب)

ترتيب المصادر: `AUTORCA_WEB_TOKEN`، ثم `AUTORCA_WEB_TOKEN_FILE`، ثم الموقع
الافتراضي `$XDG_RUNTIME_DIR/autorca/web.token` أو `~/.config/autorca/web.token`.

- الملف المولَّد يُكتب 0600 داخل مجلد 0700، ويُطبع **مساره فقط**؛ قيمة التوكن
  لا تُطبع ولا تُسجَّل أبدًا.
- الملف الموجود يُفتح بـ`O_NOFOLLOW`، ويجب أن يكون ملفًا عاديًا مملوكًا
  للمستخدم الحالي، ولا يملك أي صلاحية لمجموعة أو لغير المالك (`mode & 0o077
  == 0`). يعني 0600 و0400 و0700 مقبولة، و0644 مرفوض. غير ذلك = رفض عند البدء.
- في CI/CD يُفضّل حقن `AUTORCA_WEB_TOKEN` من البيئة بدل ملف على القرص.
- الواجهة تقرأ التوكن من `#t=<token>` وتخزنه في `sessionStorage` ثم تمسح
  الـfragment من شريط العنوان. حقل الإدخال باقٍ كبديل.

## 7. تحقق الطلب (الويب)

قبل قراءة الجسم: `Host` (قائمة loopback + المضيف المضبوط) وإلا 421، و`Origin`
(لو موجود) يجب أن يطابق نفس المضيف وإلا 403، و`Content-Type: application/json`
وإلا 415. بعدها المصادقة (401) ثم الـrate limit (429) — بهذا الترتيب تحديدًا:
طلب بتوكن غلط لا يستهلك حصة العميل. ثم حد حجم الطلب (413)، ثم سقف التحليلات
المتزامنة (503)، ومهلة قراءة للجسم (408).

## 8. رسائل الرفض

كل رفض مسار يرجع نفس الشيء:

- Web: `400 {"error": "The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory)."}`
- CLI: `[error] The path is not available to this server. Use a full path inside the allowed roots (a leading tilde is expanded to your home directory).` مع `exit 1`
- الملف الأكبر من السقف: رسالة مستقلة (`413` في الويب).

السبب الداخلي (ENOENT / EACCES / ELOOP / خارج الجذور / nlink) يُسجَّل مع معرّف
حادثة فقط، ولا يظهر في أي رد. أي خطأ غير متوقع: `500 {"error": "Analysis
failed.", "incident": "INC…"}` بلا traceback ولا مسارات. السجل يمر على تنقية
الأسرار، ويُزال منه الـquery string وأي مسار مطلق.

## 9. Git

- `GitCollector` يعمل على `AuthorizedDir`، ويفحص `.git` نسبةً لـfd المستودع
  بـ`O_NOFOLLOW`: دليل، أو gitfile، أو bare (HEAD + objects)، أو رفض.
- الـgit dir لازم يكون داخل الجذر أو داخل `AUTORCA_GIT_DIRS` (مسارات مطلقة،
  مفصولة بـ`:`). بدون ذلك تُرفض الـworktrees افتراضيًا.
- `objects/info/alternates` غير الفاضي مرفوض.
- البيئة تُبنى من الصفر: لا `GIT_DIR` ولا `GIT_WORK_TREE` ولا
  `GIT_ALTERNATE_OBJECT_DIRECTORIES` موروثة، `HOME` مؤقت، `LANG=C`،
  `GIT_CONFIG_NOSYSTEM=1`، `GIT_CONFIG_GLOBAL=/dev/null`،
  `GIT_TERMINAL_PROMPT=0`، و`core.fsmonitor=false` و`core.hooksPath=/dev/null`
  في كل استدعاء، بمهلة 30 ثانية.
- بعد التشغيل: `--absolute-git-dir` و`--show-toplevel` (لو مش bare) لازم
  يكونوا داخل الحدود.
- تثبيت الهوية: وقت البناء يُفتح git dir ويُسجَّل `(dev, ino)`. قبل **كل** أمر
  git يُعاد فتح نفس المسار بـ`O_NOFOLLOW`، ويُقارن الـinode؛ أي تبديل بين
  البناء والتشغيل يرفع خطأ بدل ما git يقرأ مستودعًا تانيًا. على لينكس يُسلَّم
  الـfd لـgit عبر `GIT_DIR=/proc/self/fd/<fd>` و`GIT_WORK_TREE=/proc/self/fd/<fd>`
  (مع `pass_fds`)، فgit يقرأ الـinode المثبت لا المسار.

## 10. الأنظمة

| | لينكس | ماك | ويندوز |
| --- | --- | --- | --- |
| رفض symlink | `O_NOFOLLOW` | `O_NOFOLLOW` | غير مدعوم |
| حل مكوّن بمكوّن | نعم | نعم (بدون `O_PATH`) | — |
| تثبيت cwd للـgit | `/proc/self/fd/<fd>` | غير مؤكد → مسار + إعادة تحقق | — |
| عزل mount | غير مطبق | غير مطبق | — |
| الحالة | دعم كامل | **best-effort** | **رفض عند البدء، exit 2** |

- الرفض على ويندوز يحدث في `cli.main()` و`web_app.main()` قبل أي قراءة إعداد
  أو فتح ملف: `AutoRCA requires Linux (macOS is best-effort). Windows is not
  supported in this version.` — بلا traceback وبلا مسارات. استيراد `access`
  نفسه لا يرفض، و`--help` و`--version` يعملان.
- على ماك: لا `openat2` ولا mount namespace، وتثبيت الـcwd بـ`/dev/fd` غير
  مؤكد. الحماية من الـhard link تعتمد على `nlink` وحده، والنظام غير حساس
  لحالة الأحرف افتراضيًا.

## 11. ما لا تضمنه هذه الطبقة

- **لا تعزل العملية**: أي كود يعمل داخل نفس العملية (أو أي إضافة تتجاوز
  `access`) يمكنه فتح الملفات بنفسه. القيد الحقيقي هو مراجعة الـdiff واختبار
  الحدود البنيوي.
- **لا تحمي من مستخدم يملك صلاحية تعديل المستودع نفسه**: هو يستطيع تعديل
  الاختبارات أو إضافة `open()`.
- **لا تمنع تسريب محتوى ملف مسموح** عبر تقرير أو شرح موديل؛ التنقية طبقة
  منفصلة قائمة.
- **`nlink == 1` مؤشر لا إثبات**: هو يمنع الاستغلال المعروف للـhard link، لا
  يثبت أن الملف غير مرتبط من مكان آخر على نظام ملفات آخر.
- **لا تحمي من mount منفصل غير معزول**: العزل الحقيقي يحتاج mount namespace،
  وهو غير مطبق.
- **ماك best-effort**، وويندوز خارج النطاق تمامًا في هذه النسخة.
- **بدون `AUTORCA_GIT_DIRS`** لا تعمل الفرق التي تستخدم worktrees.

## 12. أمثلة

```bash
# CLI: القراءة من المستودع فقط
python3 -m cli.main analyze --repo /srv/app --environment production \
    --traceback /srv/app/logs/traceback.txt

# CLI: توسيع النطاق وسقف أصغر، مع عرض الجذور
python3 -m cli.main analyze --repo /srv/app --allow-root /srv/logs \
    --max-file-bytes 2097152 --print-roots --environment production \
    --ci-log /srv/logs/ci.log

# Web
export AUTORCA_ALLOWED_ROOTS=/srv/app:/srv/logs
export AUTORCA_MAX_FILE_BYTES=8388608
python3 -m web_app.main
# افتح http://127.0.0.1:5000/#t=<التوكن من الملف المطبوع في سطر البدء>

# worktrees شرعية
export AUTORCA_GIT_DIRS=/srv/app/.git
```
