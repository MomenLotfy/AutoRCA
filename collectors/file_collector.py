"""
collectors/file_collector.py
-----------------------------------------------------------------------------
Collector بسيط — بياخد ملفًا **مفوّضًا** من طبقة الوصول (`AuthorizedFile`)
ويرجّع نصه. مش بياخد مسار، ومش بيفتح أي حاجة بنفسه: النص اللي بيرجّعه هو
اللي اتقرأ من نفس الـfd اللي اتعمل عليه الفحص في `AccessPolicy`، فالملف ما
بيتفتحش مرتين، ومفيش نافذة TOCTOU بين الفحص والقراءة.

هذا Collector لا يخترع أو يعدّل أي محتوى — بيرجّع النص كما هو حرفيًا.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

from access import AuthorizedFile


class FileCollectorError(RuntimeError):
    pass


class FileCollector:
    @staticmethod
    def collect(authorized: AuthorizedFile) -> str:
        """
        بيرجّع نص الملف المفوّض. يرمي `FileCollectorError` لو الملف فاضي
        (نفس السلوك القديم، بس من غير أي مسار في الرسالة).
        """
        content = authorized.content
        if not content.strip():
            raise FileCollectorError("The source file is empty.")
        return content
