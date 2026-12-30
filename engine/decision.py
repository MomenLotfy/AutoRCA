"""
engine/decision.py
-----------------------------------------------------------------------------
عقد القرار الموحّد: نتيجة تحليل واحدة، صريحة، قابلة للقراءة آليًا.

قبل Sprint 7 كان "الامتناع" هو مجرد غياب فرضية بحالة `selected`. دلوقتي كل
تحليل مكتمل بيرجّع `Decision` فيه:

- `status`: diagnosed | abstained | unsupported | analysis_failed
- `reason_code`: سبب آلي من مجموعة مغلقة (أو None لو diagnosed)
- `selected` / `candidates`: القرار والترتيب (الترتيب مش إثبات كفاية)
- `supporting_ids` / `contradicting_ids`: الأدلة اللي اتحسبت فعليًا
- `extraction_failures`: أي extractor وقع، عشان "نص مقطوع" ما يبقاش "مفيش دليل"
- `detail`: جملة واحدة للبشر، مش بديل عن الـreason_code

الحالات الأربعة منفصلة عمدًا: مدخل غير مدعوم ≠ فشل استخلاص ≠ امتناع مشروع.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

STATUS_DIAGNOSED = "diagnosed"
STATUS_ABSTAINED = "abstained"
STATUS_UNSUPPORTED = "unsupported"
STATUS_ANALYSIS_FAILED = "analysis_failed"

STATUSES: Tuple[str, ...] = (
    STATUS_DIAGNOSED,
    STATUS_ABSTAINED,
    STATUS_UNSUPPORTED,
    STATUS_ANALYSIS_FAILED,
)

# أسباب الامتناع (status=abstained). كل سبب ليه معنى واحد بس.
REASON_NO_MATCHING_EVIDENCE = "NO_MATCHING_EVIDENCE"
REASON_INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
REASON_AMBIGUOUS_EVIDENCE = "AMBIGUOUS_EVIDENCE"
REASON_CONFLICTING_EVIDENCE = "CONFLICTING_EVIDENCE"
REASON_INCOMPLETE_ANALYSIS = "INCOMPLETE_ANALYSIS"
REASON_DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"
REASON_UNSUPPORTED_FAILURE_TYPE = "UNSUPPORTED_FAILURE_TYPE"

# أسباب حالة unsupported / analysis_failed.
REASON_UNSUPPORTED_PLATFORM = "UNSUPPORTED_PLATFORM"
REASON_ANALYSIS_ERROR = "ANALYSIS_ERROR"

REASON_CODES: Tuple[str, ...] = (
    REASON_NO_MATCHING_EVIDENCE,
    REASON_INSUFFICIENT_EVIDENCE,
    REASON_AMBIGUOUS_EVIDENCE,
    REASON_CONFLICTING_EVIDENCE,
    REASON_INCOMPLETE_ANALYSIS,
    REASON_DEADLINE_EXCEEDED,
    REASON_UNSUPPORTED_FAILURE_TYPE,
    REASON_UNSUPPORTED_PLATFORM,
    REASON_ANALYSIS_ERROR,
)

# خريطة exit code واحدة، وهي المصدر الوحيد للـ CLI.
EXIT_CODE_BY_STATUS: Dict[str, int] = {
    STATUS_DIAGNOSED: 0,
    STATUS_ANALYSIS_FAILED: 1,
    STATUS_ABSTAINED: 2,
    STATUS_UNSUPPORTED: 3,
}

_HUMAN_DETAIL: Dict[str, str] = {
    REASON_NO_MATCHING_EVIDENCE: (
        "No evidence matching any supported failure type was found in the provided inputs."
    ),
    REASON_INSUFFICIENT_EVIDENCE: (
        "Evidence was found but does not meet the sufficiency requirements of the matching rule."
    ),
    REASON_AMBIGUOUS_EVIDENCE: (
        "Several candidates are plausible and the evidence cannot distinguish between them."
    ),
    REASON_CONFLICTING_EVIDENCE: (
        "The leading candidate is contradicted by attributable evidence from the same analysis."
    ),
    REASON_INCOMPLETE_ANALYSIS: (
        "Required extraction did not complete, so the remaining evidence is not enough to decide."
    ),
    REASON_UNSUPPORTED_FAILURE_TYPE: (
        "A failure signature was observed, but its type is outside the supported taxonomy."
    ),
    REASON_DEADLINE_EXCEEDED: (
        "The analysis did not finish within its time budget; this is an infrastructure limit, "
        "not a diagnostic statement."
    ),
    REASON_UNSUPPORTED_PLATFORM: "This platform is not supported by this version.",
    REASON_ANALYSIS_ERROR: "The analysis could not be completed safely.",
}


@dataclass(frozen=True)
class ExtractionFailure:
    """فشل extractor واحد. بيتسجّل، ومش بيحوّل التحليل لنتيجة فاضية ناجحة."""

    extractor_id: str
    source: str
    error_type: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "extractor_id": self.extractor_id,
            "source": self.source,
            "error_type": self.error_type,
            "message": self.message,
        }


@dataclass(frozen=True)
class Decision:
    status: str
    reason_code: Optional[str] = None
    selected: Optional[object] = None
    candidates: Sequence[object] = ()
    supporting_ids: Tuple[str, ...] = ()
    contradicting_ids: Tuple[str, ...] = ()
    extraction_failures: Tuple[ExtractionFailure, ...] = ()
    detail: str = ""
    # كود آلي لسبب عدم الكفاية بالضبط (Wave 3): بيتسجل عند الفرع اللي قرر
    # الـreason، عشان التقرير يقول "ليه ما اتشخصش" من غير إعادة اشتقاق.
    sufficiency_detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"status غير صالح '{self.status}'.")
        if self.status == STATUS_DIAGNOSED and self.reason_code is not None:
            raise ValueError("الحالة diagnosed ما بتاخدش reason_code.")
        if self.status != STATUS_DIAGNOSED and self.reason_code not in REASON_CODES:
            raise ValueError(
                f"reason_code مطلوب ومسموح للحالة '{self.status}'، وجاء "
                f"'{self.reason_code}'."
            )

    @property
    def diagnosed(self) -> bool:
        return self.status == STATUS_DIAGNOSED

    @property
    def exit_code(self) -> int:
        return EXIT_CODE_BY_STATUS[self.status]

    def to_dict(self) -> Dict[str, object]:
        return {
            "status": self.status,
            "reason_code": self.reason_code,
            "detail": self.detail or _HUMAN_DETAIL.get(self.reason_code or "", ""),
            "sufficiency_detail": self.sufficiency_detail or None,
            "selected": self.selected.to_dict() if self.selected is not None else None,
            "candidates": [
                candidate.to_dict() if hasattr(candidate, "to_dict") else dict(candidate)
                for candidate in self.candidates
            ],
            "supporting_evidence_ids": list(self.supporting_ids),
            "contradicting_evidence_ids": list(self.contradicting_ids),
            "extraction_failures": [failure.to_dict() for failure in self.extraction_failures],
        }


def unsupported_platform_decision(message: str) -> Decision:
    return Decision(
        status=STATUS_UNSUPPORTED,
        reason_code=REASON_UNSUPPORTED_PLATFORM,
        detail=message,
    )


def analysis_failed_decision(message: str, failures: Sequence[ExtractionFailure] = ()) -> Decision:
    return Decision(
        status=STATUS_ANALYSIS_FAILED,
        reason_code=REASON_ANALYSIS_ERROR,
        detail=message,
        extraction_failures=tuple(failures),
    )


def human_detail(reason_code: Optional[str]) -> str:
    return _HUMAN_DETAIL.get(reason_code or "", "")


__all__ = [
    "Decision",
    "ExtractionFailure",
    "STATUS_DIAGNOSED",
    "STATUS_ABSTAINED",
    "STATUS_UNSUPPORTED",
    "STATUS_ANALYSIS_FAILED",
    "STATUSES",
    "REASON_NO_MATCHING_EVIDENCE",
    "REASON_INSUFFICIENT_EVIDENCE",
    "REASON_AMBIGUOUS_EVIDENCE",
    "REASON_CONFLICTING_EVIDENCE",
    "REASON_INCOMPLETE_ANALYSIS",
    "REASON_DEADLINE_EXCEEDED",
    "REASON_UNSUPPORTED_FAILURE_TYPE",
    "REASON_UNSUPPORTED_PLATFORM",
    "REASON_ANALYSIS_ERROR",
    "REASON_CODES",
    "EXIT_CODE_BY_STATUS",
    "unsupported_platform_decision",
    "analysis_failed_decision",
    "human_detail",
]
