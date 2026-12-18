from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict

from redaction import redact_structure, redact_text
from rca_request.rca_request_builder import RCARequest
from validation.final_rca_validator import FinalRCAValidator
from llm.client import LLMClient


class LLMAnalysisService:
    """Runs provider generation and applies the deterministic validator gate."""

    def __init__(self, client: LLMClient, validator: FinalRCAValidator | None = None) -> None:
        self._client = client
        self._validator = validator or FinalRCAValidator()

    def generate_validated(self, request: RCARequest) -> Dict[str, Any]:
        # حد التنقية الثالث: أي عميل (حقيقي أو mock) بياخد طلب منقّى، حتى لو
        # الاستدعاء جه من مسار لم يمر على تنقية المصادر.
        safe_request = self._redact_request(request)
        final_rca = self._client.generate(safe_request)
        self._validator.validate_or_raise(safe_request.to_dict(), final_rca)
        return redact_structure(final_rca)

    @staticmethod
    def _redact_request(request: RCARequest) -> RCARequest:
        safe_request = replace(
            request,
            repository_context=redact_structure(request.repository_context),
            supporting_evidence=redact_structure(request.supporting_evidence),
            contradicting_evidence=redact_structure(request.contradicting_evidence),
            diff_excerpt=redact_text(request.diff_excerpt),
            log_excerpt=redact_text(request.log_excerpt),
        )
        # لو مفيش أي سر، نفس الكائن يفضل زي ما هو (مفيش نسخة زيادة ولا تغيير
        # في الهوية اللي الطبقات التانية بتعتمد عليها).
        return request if safe_request == request else safe_request