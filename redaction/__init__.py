"""
redaction
-----------------------------------------------------------------------------
طبقة التنقية المركزية لـ AutoRCA.

حدود الاستخدام (كلها في مكان واحد، والقواعد في مكان واحد):
- pipeline.py            بعد الجمع وقبل بناء الأدلة (المصادر كلها).
- rca_request builder    قبل تركيب حمولة الـ LLM (الملخصات والمقاطع).
- llm/service + client   قبل إرسال أي شيء للمزود.
- reporting renderer     قبل إخراج التقرير النهائي.
- web_app                قبل إرجاع أي رد من الـ API، وقبل كتابة رسالة خطأ.
- logging filter         قبل كتابة أي سجل — على مستوى السجل نفسه (LogRecord)
                          عشان كل الـloggers والـhandlers تتغطى، مش الـroot بس.

الاستخدام السريع:
    from redaction import redact_text, redact_structure
    safe = redact_text(raw)                 # نص
    safe_payload = redact_structure(payload)  # dict / list / tuple
-----------------------------------------------------------------------------
"""

from redaction.logging_filter import (
    RedactionLogFilter,
    RedactionLogRecord,
    active_redactor,
    install_log_filter,
    install_log_redaction,
    uninstall_log_redaction,
)
from redaction.patterns import DEFAULT_RULES, NON_SECRET_VALUES, RedactionRule, looks_like_secret
from redaction.redactor import (
    RedactionReport,
    Redactor,
    default_redactor,
    redact_structure,
    redact_text,
)

__all__ = [
    "DEFAULT_RULES",
    "NON_SECRET_VALUES",
    "RedactionLogFilter",
    "RedactionLogRecord",
    "RedactionReport",
    "RedactionRule",
    "Redactor",
    "default_redactor",
    "active_redactor",
    "install_log_filter",
    "install_log_redaction",
    "looks_like_secret",
    "redact_structure",
    "redact_text",
    "uninstall_log_redaction",
]
