"""تصنيف مسار الإطار: كود المستخدم ولا مكتبة؟

الـtraceback بيرتّب الإطارات من الأبعد (كود المستخدم) للأعمق (مكان رفع
الاستثناء). آخر إطار تطبيقي هو أقرب مكان للخطأ في كود المستخدم، لكن الإطارات
الداخلية للمكتبات (stdlib / site-packages / frozen) مش مكان يصلحه المستخدم.

القاعدة هنا بتشتغل على **مكوّنات المسار** بعد توحيد الفواصل، مش على نص المسار،
عشان تشتغل على ويندوز (`C:\\Python311\\Lib\\os.py`) وعلى POSIX في نفس الوقت،
وما تخلطش مجلد مشروع اسمه `lib/python_utils` بمجلد stdlib.

حدود مقصودة: الاعتماديات المُضمَّنة جوه شجرة المشروع (vendored، زي `vendor/`
أو `third_party/`) بتتسجل **كإطار تطبيقي**، لأنها كود المشروع نفسه وبيتصلح منه.
التمييز بينها وبين المكتبات الخارجية محتاج قاعدة أسماء مجلدات تانية، وهي نفس
نوع الهشاشة اللي بنحاول نتجنبه هنا.
"""

from __future__ import annotations

import re
from typing import Optional

# إطارات داخلية مولّدة وقت التشغيل (PyInstaller / exec / REPL) مش ملفات على القرص.
_INTERNAL_FRAME_PREFIXES = ("<frozen", "<string", "<stdin", "<console", "<ipython-input")

# مجلدات تثبيت الحزم الخارجية (pip / virtualenv / distro packaging).
_DISTRIBUTION_COMPONENTS = frozenset({"site-packages", "dist-packages"})

# مجلد stdlib على POSIX وداخل الـvenv: lib/python3.11، lib64/python3، lib/python،
# وبايثون 3.13 الـfree-threaded: lib/python3.13t.
_STDLIB_PARENT_COMPONENTS = frozenset({"lib", "lib64"})
_STDLIB_PYTHON_COMPONENT = re.compile(r"^python(\d+(\.\d+)?)?t?$")

# تثبيت بايثون على ويندوز: C:\Python311\Lib\os.py، وC:\Python313t\Lib\os.py
# (لازم يتبعه مكوّن Lib).
_WINDOWS_INSTALL_COMPONENT = re.compile(r"^[Pp]ython\d+(\.\d+)?t?$")
_WINDOWS_LIB_COMPONENT = "lib"

# macOS framework: .../Python.framework/Versions/3.11/lib/python3.11/os.py
_FRAMEWORK_COMPONENT = re.compile(r"^[Pp]ython(\d+(\.\d+)?)?\.framework$")


def is_library_frame(file_path: Optional[str]) -> bool:
    """True لو المسار بتاع إطار مكتبة داخلية، False لو كود المستخدم."""
    if not file_path:
        return False

    normalised = file_path.replace("\\", "/")
    if normalised.startswith("<"):
        return normalised.startswith(_INTERNAL_FRAME_PREFIXES)

    components = [component for component in normalised.split("/") if component]
    for index, component in enumerate(components):
        if component in _DISTRIBUTION_COMPONENTS:
            return True
        if _FRAMEWORK_COMPONENT.match(component):
            return True
        if index + 1 >= len(components):
            continue
        next_component = components[index + 1]
        if (
            component in _STDLIB_PARENT_COMPONENTS
            and _STDLIB_PYTHON_COMPONENT.match(next_component)
        ):
            return True
        if (
            _WINDOWS_INSTALL_COMPONENT.match(component)
            and next_component.lower() == _WINDOWS_LIB_COMPONENT
        ):
            return True

    return False
