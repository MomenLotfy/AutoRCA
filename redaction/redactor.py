"""
redaction/redactor.py
-----------------------------------------------------------------------------
محرك التنقية المركزي: نقطة واحدة تعرف كل الأنماط، وكل حدود النظام بتناديها.

الخصائص المضمونة:
- حتمي: نفس المدخل → نفس المخرج، ونفس الترتيب (DEFAULT_RULES بالترتيب).
- idempotent: تنقية النص المنقّى مرة تانية ما بتغيّرش حاجة، لأن العناصر
  البديلة مثل [REDACTED:API_KEY] لا تطابق أي نمط، ولأن فحص الإسناد يرفض
  القيم التي تبدأ بـ [REDACTED.
- لا يخزّن القيم: التقرير يحتوي عدادات لكل قاعدة فقط (اسم القاعدة وعدد
  الاستبدالات)، ولا يحتوي أي قيمة أصلية ولا حتى مقتطف منها.
- لا يستخدم شبكة ولا خدمة خارجية ولا أي استدعاء غير قياسي.
- لا يحذف السطر: يستبدل السر فقط ويترك باقي النص، فسياق الـ RCA يفضل موجود.
- يتعامل مع أي مدخل بأمان: None → ""، bytes → فك ترميز متسامح، أي نوع تاني
  → يُعاد كما هو بدون تحويل ضمني إلى نص.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from redaction.patterns import DEFAULT_RULES, RedactionRule
from redaction.private_keys import DEFAULT_SCANNERS, PrivateKeyScanner


@dataclass(frozen=True)
class RedactionReport:
    """نتيجة التنقية: النص + عدادات لكل قاعدة (بدون أي قيمة أصلية)."""

    text: str
    counts: Mapping[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def changed(self) -> bool:
        return self.total > 0


class Redactor:
    """يطبّق قواعد التنقية بالترتيب. قابل للتوسيع بقواعد إضافية بدون تعديل."""

    def __init__(
        self,
        rules: Optional[Iterable[RedactionRule]] = None,
        scanners: Optional[Iterable[PrivateKeyScanner]] = None,
    ) -> None:
        self._rules: Tuple[RedactionRule, ...] = tuple(rules) if rules is not None else DEFAULT_RULES
        self._scanners: Tuple[PrivateKeyScanner, ...] = (
            tuple(scanners) if scanners is not None else DEFAULT_SCANNERS
        )

    @property
    def rules(self) -> Tuple[RedactionRule, ...]:
        return self._rules

    @property
    def scanners(self) -> Tuple[PrivateKeyScanner, ...]:
        return self._scanners

    def redact(self, text: Any) -> RedactionReport:
        """ينقّي نص ويُرجّع التقرير. يقبل None وbytes بأمان."""
        if text is None:
            return RedactionReport(text="")
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        if not isinstance(text, str):
            # مفيش تحويل ضمني: نوع غير نصي يُعاد كما هو بلا تنقية ولا كسر.
            return RedactionReport(text=text)  # type: ignore[arg-type]

        counts: Dict[str, int] = {}
        current = text
        # الماسحات الأول: ليها منطق خاص مش تعبير نمطي (مفاتيح PEM بلا سقف طول).
        for scanner in self._scanners:
            current, hits = scanner.apply(current)
            if hits:
                counts[scanner.name] = counts.get(scanner.name, 0) + hits
        lowered = None
        for rule in self._rules:
            may_match, lowered = self._prefilter_may_match(
                rule, current, lowered
            )
            if not may_match:
                continue
            updated = self._apply_rule(rule, current, counts)
            if updated != current:
                lowered = None
            current = updated
        return RedactionReport(text=current, counts={k: v for k, v in counts.items() if v})

    def redact_text(self, text: Any) -> str:
        """اختصار: النص المنقّى فقط."""
        return self.redact(text).text

    def redact_structure(self, value: Any) -> Any:
        """
        ينقّي كل السلاسل النصية داخل بنية (dict / list / tuple) بنفس القواعد.
        المفاتيح تُترك كما هي (أسماء حقول، مش قيم)، وباقي الأنواع تُمرَّر كما هي.
        """
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {key: self.redact_structure(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.redact_structure(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_structure(item) for item in value)
        return value

    @staticmethod
    def _prefilter_may_match(rule, text, lowered):
        """(may_match, lowered_cache). False only when proven no-match.

        Exact-case literals are searched in the text itself.
        Case-insensitive literals (declared lowercase) search a lazily
        computed lowered copy, and may skip only when the text is
        ASCII: Python (?i) folds some non-ASCII codepoints (e.g.
        long-s matches "s"), so non-ASCII text always full-scans.
        """
        if not rule.prefilter:
            return True, lowered
        if not rule.prefilter_case_insensitive:
            return any(lit in text for lit in rule.prefilter), lowered
        if not text.isascii():
            return True, lowered
        if lowered is None:
            lowered = text.lower()
        return any(lit in lowered for lit in rule.prefilter), lowered

    def _apply_rule(self, rule: RedactionRule, text: str, counts: Dict[str, int]) -> str:
        def _substitute(match: "Any") -> str:
            if rule.replacer is not None:
                replacement = rule.replacer(match)
                if replacement is None:
                    return match.group(0)
            else:
                replacement = self._default_replacement(match, rule)
            counts[rule.name] = counts.get(rule.name, 0) + 1
            return replacement

        return rule.pattern.sub(_substitute, text)

    @staticmethod
    def _default_replacement(match: "Any", rule: RedactionRule) -> str:
        whole = match.group(0)
        start, end = match.span(rule.group)
        offset = match.start(0)
        return f"{whole[: start - offset]}{rule.token}{whole[end - offset:]}"


_DEFAULT_REDACTOR = Redactor()


def default_redactor() -> Redactor:
    """المحرك المشترك الذي تستخدمه كل الطبقات."""
    return _DEFAULT_REDACTOR


def redact_text(text: Any) -> str:
    """تنقية نص واحد بالقواعد الافتراضية."""
    return _DEFAULT_REDACTOR.redact_text(text)


def redact_structure(value: Any) -> Any:
    """تنقية كل السلاسل داخل بنية (dict / list / tuple)."""
    return _DEFAULT_REDACTOR.redact_structure(value)
