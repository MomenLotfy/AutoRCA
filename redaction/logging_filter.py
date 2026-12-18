"""
redaction/logging_filter.py
-----------------------------------------------------------------------------
فلتر logging ينقّي رسائل السجلات قبل كتابتها، حتى لا يظهر أي سر في اللوج
حتى لو جاء داخل رسالة استثناء أو رسالة خطأ.

الاستخدام:
    from redaction import install_log_filter
    install_log_filter()          # على الـ root logger

الفلتر يغطي:
- record.msg وrecord.args (رسائل %s/%d).
- النص المنسّق للاستثناء (exc_text) لو موجود.
- لا يغيّر مستوى التسجيل ولا يخفي أي سجل — يستبدل القيم فقط.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import logging
import traceback
from typing import Optional

from redaction.redactor import Redactor, default_redactor

_FILTER_MARKER = "_autorca_redaction_filter"


class RedactionLogFilter(logging.Filter):
    """ينقّي رسالة السجل ووسائطها ونص الاستثناء."""

    def __init__(self, redactor: Optional[Redactor] = None) -> None:
        super().__init__()
        self._redactor = redactor or default_redactor()
        setattr(self, _FILTER_MARKER, True)

    def filter(self, record: logging.LogRecord) -> bool:
        # ننسّق الرسالة كاملة الأول (msg + args) عشان السياق يفضل كامل، وبعدين
        # ننقّي الناتج. من غير كده سر زي "Bearer <token>" بيتقسم على msg وargs
        # ومحدش فيهم لوحده يبان كسر.
        if isinstance(record.msg, str):
            try:
                message = record.getMessage()
            except (TypeError, ValueError):
                # صيغة وسائط غلط: ننقّي النص ونلغي الوسائط بدل ما نكسر السجل.
                record.msg = self._redactor.redact_text(record.msg)
                record.args = ()
            else:
                record.msg = self._redactor.redact_text(message)
                record.args = ()

        if record.exc_info and not record.exc_text:
            formatted = "".join(traceback.format_exception(*record.exc_info))
            record.exc_text = self._redactor.redact_text(formatted)

        return True


def install_log_filter(
    logger: Optional[logging.Logger] = None, redactor: Optional[Redactor] = None
) -> RedactionLogFilter:
    """يثبّت الفلتر على الـ logger المطلوب (أو الـ root) مرة واحدة فقط."""
    target = logger or logging.getLogger()
    for existing in target.filters:
        if getattr(existing, _FILTER_MARKER, False):
            return existing  # type: ignore[return-value]
    log_filter = RedactionLogFilter(redactor)
    target.addFilter(log_filter)
    return log_filter
