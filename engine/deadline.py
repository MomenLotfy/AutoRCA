"""
engine/deadline.py
-----------------------------------------------------------------------------
ميزانية زمن واحدة لكل طلب، ومؤشر إلغاء واحد، من غير أي حالة عالمية.

القواعد:
- الساعة `time.monotonic` فقط (مفيش time.time، عشان تغيير ساعة النظام
  ما يمدّش أو يقصّر الميزانية).
- الـDeadline بيتعمل مرة واحدة عند حد الطلب، وبيتمرر صريحًا لكل مرحلة —
  مفيش thread-local ومفيش global، ومفيش إعادة ضبط لكل مرحلة.
- `timeout_for(stage, cap)` بيرجّع `min(cap, remaining)`، فمرحلة بطيئة
  بتاكل من ميزانية اللي بعدها بدل ما تمدّها.
- الإلغاء (إغلاق الخادم) بيستخدم نفس المسار: `check()` بيرمي `Cancelled`
  لو مؤشر الإلغاء اشتغل.

الفرق بين `DeadlineExceeded` و`Cancelled` مقصود: الأول بنية تحتية (504)،
والتاني إغلاق الخادم (الاتصال بيتقطع، ومفيش ادعاء إلغاء لأي عملية مش
قابلة للمقاطعة زي socket الـLLM).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional

DEFAULT_BUDGET_SECONDS = 120.0


class DeadlineExceeded(Exception):
    """انتهت ميزانية الطلب قبل اكتمال المرحلة."""

    def __init__(self, stage: str, remaining: float = 0.0) -> None:
        self.stage = stage
        self.remaining = remaining
        super().__init__(f"deadline exceeded before stage '{stage}' completed")


class Cancelled(Exception):
    """الخادم بيتقفل، والمرحلة اتوقفت عند أول نقطة تحقق."""

    def __init__(self, stage: str) -> None:
        self.stage = stage
        super().__init__(f"cancelled before stage '{stage}' completed")


@dataclass(frozen=True)
class Deadline:
    started: float
    budget: float
    cancel_event: Optional[object] = None

    @classmethod
    def start(
        cls, budget: float = DEFAULT_BUDGET_SECONDS, cancel_event: Optional[object] = None
    ) -> "Deadline":
        if budget <= 0:
            raise ValueError("budget لازم يكون أكبر من صفر.")
        return cls(started=time.monotonic(), budget=float(budget), cancel_event=cancel_event)

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def remaining(self) -> float:
        return max(0.0, self.budget - self.elapsed())

    def expired(self) -> bool:
        return self.remaining() <= 0.0

    def cancelled(self) -> bool:
        event = self.cancel_event
        return bool(event is not None and getattr(event, "is_set", lambda: False)())

    def check(self, stage: str) -> None:
        """نقطة تحقق واحدة: إلغاء الأول، وبعدين انتهاء الميزانية."""
        if self.cancelled():
            raise Cancelled(stage)
        remaining = self.remaining()
        if remaining <= 0.0:
            raise DeadlineExceeded(stage, remaining)

    def timeout_for(self, stage: str, cap: float) -> float:
        """
        مهلة المرحلة = الأقل بين سقفها الخاص والمتبقي من ميزانية الطلب.
        لو المتبقي خلص، بنرمي بدل ما نبعت مهلة صفر لـsubprocess أو socket.
        """
        self.check(stage)
        remaining = self.remaining()
        if remaining < 0.01:
            raise DeadlineExceeded(stage, remaining)
        return min(float(cap), remaining)

    def snapshot(self) -> Dict[str, float]:
        return {
            "budget_seconds": round(self.budget, 3),
            "elapsed_seconds": round(self.elapsed(), 3),
            "remaining_seconds": round(self.remaining(), 3),
        }
