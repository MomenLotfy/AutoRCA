from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json
import re
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

import jsonschema

import yaml

from config.rules_config import RulesConfig
from engine.decision import (
    REASON_DEADLINE_EXCEEDED,
    STATUS_ANALYSIS_FAILED,
    Decision,
    ExtractionFailure,
    analysis_failed_decision,
)
import logging

from engine.deadline import Cancelled, Deadline, DeadlineExceeded
from engine.rule_engine import Hypothesis, RuleEngine
from engine.scoring_engine import ScoringEngine
from evidence.correlation import correlate_container_oom, correlate_env_crash, correlate_fatal_exception
from evidence.evidence_builder import EvidenceBuilder, EvidenceIdGenerator
from extractors.base import ExtractionContext, ObservationIdGenerator, Observation
from extractors.registry import VALID_SOURCES, registry
from redaction import redact_text

import extractors.missing_env_extractor  # noqa: F401
import extractors.missing_dependency_extractor  # noqa: F401
import extractors.port_conflict_extractor  # noqa: F401
import extractors.diff_extractor  # noqa: F401
import extractors.container_oom_extractor  # noqa: F401
import extractors.k8s_pod_extractor  # noqa: F401
import extractors.k8s_events_extractor  # noqa: F401
import extractors.fatal_exception_extractor  # noqa: F401
import extractors.language_fatal_extractor  # noqa: F401
import extractors.import_error_extractor  # noqa: F401
import extractors.missing_secret_extractor  # noqa: F401
import extractors.test_output_extractor  # noqa: F401
import extractors.docker_build_extractor  # noqa: F401


class PipelineConfigError(ValueError):
    pass


class EvidenceContractError(ValueError):
    """دليل اتولّد بشكل يخالف schemas/evidence.schema.json. عطل داخلي، مش مدخل."""


EXTRACTION_COMPLETED_WITH_EVIDENCE = "completed_with_evidence"
EXTRACTION_COMPLETED_WITHOUT_EVIDENCE = "completed_without_evidence"
EXTRACTION_FAILED = "failed"
EXTRACTION_SKIPPED = "skipped"
EXTRACTION_CANCELLED = "cancelled_or_timed_out"

EVIDENCE_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "evidence.schema.json"
_ANALYSIS_ID_PLACEHOLDER = "AR00000000-001"

LOG = logging.getLogger("autorca.pipeline")
# الصيغ المقبولة لمعرّف التحليل، معلنة هنا بدل ما تكون ضمنية:
# 1) الإنتاج المؤرّخ: AR########-<suffix>  (AR20260101-001، AR20260716-REGRESSION-002)
# 2) الإنتاج المُوسَّم:  AR-<suffix>        (AR-TEST-FRAME-001)
# 3) الـcorpus:        INC-<suffix>        (INC-ABST-03، INC-FT001-01)
# أي معرّف تاني بيترفض قبل أي normalize، فمفيش معرّف عشوائي بيعدّي.
ACCEPTED_ANALYSIS_ID_PATTERNS: Tuple["re.Pattern[str]", ...] = (
    re.compile(r"^AR[0-9]{8}-[A-Za-z0-9]+(-[A-Za-z0-9]+)*$"),
    re.compile(r"^AR-[A-Za-z0-9]+(-[A-Za-z0-9]+)*$"),
    re.compile(r"^INC-[A-Z0-9]+(-[A-Z0-9]+)*$"),
)


@lru_cache(maxsize=1)
def _evidence_validator() -> "jsonschema.Draft7Validator":
    with EVIDENCE_SCHEMA_PATH.open(encoding="utf-8") as schema_file:
        schema = json.load(schema_file)
    return jsonschema.Draft7Validator(schema)


def validate_evidence_contract(evidence_list: List[dict]) -> None:
    """
    تحقق واحد عند الحد بين منتج الدليل (EvidenceBuilder) ومستهلكه (RuleEngine).
    مفيش coercion ومفيش تجاهل: أي مخالفة بترمي EvidenceContractError،
    والدليل الغلط ما بيوصلش للقواعد أبدًا.
    """
    analysis_ids = {str(evidence.get("analysis_id", "")) for evidence in evidence_list}
    if analysis_ids and (len(analysis_ids) > 1 or "" in analysis_ids):
        raise EvidenceContractError(
            "evidence carries inconsistent or empty analysis_id values: "
            + ", ".join(sorted(analysis_ids))
        )

    # المعرّف الأصلي بيتحقق من صيغة مقبولة صريحة قبل أي normalize، فمفيش
    # معرّف عشوائي بيعدّي. الصيغتين معلنتين: الإنتاج والـcorpus.
    for analysis_id in sorted(analysis_ids):
        if not any(
            pattern.match(analysis_id) for pattern in ACCEPTED_ANALYSIS_ID_PATTERNS
        ):
            raise EvidenceContractError(
                "evidence analysis_id does not match an accepted format: "
                + analysis_id
            )

    for evidence in evidence_list:
        # صيغة معرّف التحليل ملك المستدعي: الإنتاج بيستخدم AR########-###،
        # والـevaluation harness بيستخدم معرّفات الـcorpus (INC-...). بنتحقق
        # من كل حقل تاني بالـschema الكامل، والمعرّف نفسه بيتحقق من اتساقه فوق.
        candidate = dict(evidence)
        candidate["analysis_id"] = _ANALYSIS_ID_PLACEHOLDER
        errors = sorted(
            _evidence_validator().iter_errors(candidate), key=lambda e: list(e.path)
        )
        if errors:
            raise EvidenceContractError(
                "evidence '" + str(evidence.get("id")) + "' violates evidence.schema.json: "
                + "; ".join(error.message for error in errors[:3])
            )


@dataclass(frozen=True)
class PipelineInput:
    analysis_id: str
    sources: Dict[str, str]


@dataclass(frozen=True)
class PipelineResult:
    analysis_id: str
    observations: List[Observation]
    evidence_list: List[dict]
    hypotheses: List[Hypothesis]
    decision: Optional[Decision] = None
    extraction: Tuple[dict, ...] = ()

    @property
    def selected(self) -> Optional[Hypothesis]:
        if self.decision is not None:
            return self.decision.selected
        for hypothesis in self.hypotheses:
            if hypothesis.status == "selected":
                return hypothesis
        return None

    @property
    def status(self) -> Optional[str]:
        return self.decision.status if self.decision is not None else None

    @property
    def reason_code(self) -> Optional[str]:
        return self.decision.reason_code if self.decision is not None else None


class AnalysisPipeline:
    def __init__(self, rules_config: RulesConfig, taxonomy_index: Dict[str, dict]) -> None:
        self._rules_config = rules_config
        self._taxonomy_index = taxonomy_index
        self._rule_engine = RuleEngine(rules_config)
        self._scoring_engine = ScoringEngine(rules_config)
        self._evidence_builder = EvidenceBuilder(rules_config, taxonomy_index)

    @classmethod
    def from_config_files(cls, rules_config_path, taxonomy_path) -> "AnalysisPipeline":
        rules_config = RulesConfig.from_file(rules_config_path)
        taxonomy_index = cls._load_taxonomy_index(Path(taxonomy_path))
        return cls(rules_config, taxonomy_index)

    @staticmethod
    def _load_taxonomy_index(path: Path) -> Dict[str, dict]:
        if not path.exists():
            raise PipelineConfigError(f"taxonomy.yaml غير موجود في المسار: {path}")
        with path.open(encoding="utf-8") as f:
            taxonomy = yaml.safe_load(f)

        return {
            entry["id"]: {
                "type": entry["type"],
                "category": entry["category"],
                "default_severity": entry["default_severity"],
            }
            for entry in taxonomy["failure_types"]
        }

    def run(
        self, pipeline_input: PipelineInput, deadline: Optional[Deadline] = None
    ) -> PipelineResult:
        try:
            if deadline is not None:
                deadline.check("extraction")
        except DeadlineExceeded as exc:
            return self._deadline_result(pipeline_input, (), (), exc)

        observations, failures, extraction, run_count, succeeded = self._run_extraction(
            pipeline_input, deadline
        )

        try:
            if deadline is not None:
                deadline.check("evidence")
            observations = correlate_container_oom(observations)
            observations = correlate_fatal_exception(observations)
            observations = correlate_env_crash(observations, pipeline_input.sources.get("traceback"))
            evidence_list = self._evidence_builder.build_evidence(
                analysis_id=pipeline_input.analysis_id,
                observations=observations,
                id_generator=EvidenceIdGenerator(),
            )
            validate_evidence_contract(evidence_list)
        except EvidenceContractError as exc:
            # عقد الدليل اتخرق: التحليل ما اكتملش. الحالة analysis_failed صريحة،
            # مش تشخيص ومش امتناع، والدليل الغلط ما بيرجعش في النتيجة.
            LOG.warning("evidence contract violation: %s", redact_text(str(exc)))
            return self._contract_violation_result(
                pipeline_input, observations, extraction
            )
        except DeadlineExceeded as exc:
            return self._deadline_result(pipeline_input, observations, extraction, exc)

        # كل الـ extractors وقعت: التحليل نفسه ما اكتملش، وده فشل تحليل
        # صريح — مش نتيجة فاضية ناجحة ومش امتناع.
        if run_count and not succeeded:
            decision = analysis_failed_decision(
                "Every extractor failed; the analysis could not be completed.", failures
            )
            return PipelineResult(
                analysis_id=pipeline_input.analysis_id,
                observations=observations,
                evidence_list=evidence_list,
                hypotheses=[],
                decision=decision,
                extraction=extraction,
            )

        try:
            if deadline is not None:
                deadline.check("decision")
        except DeadlineExceeded as exc:
            return self._deadline_result(pipeline_input, observations, extraction, exc)

        coverage = self._evidence_builder.observation_coverage(observations)
        decision = self._rule_engine.decide(
            analysis_id=pipeline_input.analysis_id,
            evidence_list=evidence_list,
            extraction_failures=failures,
            observations_present=bool(observations),
            unmapped_observations=coverage["unmapped"] > 0 and coverage["near_miss"] == 0,
        )

        return PipelineResult(
            analysis_id=pipeline_input.analysis_id,
            observations=observations,
            evidence_list=evidence_list,
            hypotheses=list(decision.candidates),
            decision=decision,
            extraction=extraction,
        )

    def _contract_violation_result(
        self,
        pipeline_input: PipelineInput,
        observations: List[Observation],
        extraction: Tuple[dict, ...],
    ) -> PipelineResult:
        """
        عقد الدليل اتخرق: مفيش قرار تشخيص ومفيش امتناع. الرسالة ثابتة ومنقّاة،
        والتفصيل بيتكتب في السجل المنقّى فقط، والدليل الفاسد ما بيوصلش لأي حد.
        """
        decision = analysis_failed_decision(
            "The evidence contract was violated; the analysis could not be completed."
        )
        return PipelineResult(
            analysis_id=pipeline_input.analysis_id,
            observations=observations,
            evidence_list=[],
            hypotheses=[],
            decision=decision,
            extraction=extraction,
        )

    def _deadline_result(
        self,
        pipeline_input: PipelineInput,
        observations: List[Observation],
        extraction: Tuple[dict, ...],
        exc: DeadlineExceeded,
    ) -> PipelineResult:
        """
        الميزانية خلصت قبل ما القرار الحتمي يكتمل: analysis_failed بـ
        DEADLINE_EXCEEDED (504 في الـweb، exit 1 في الـCLI). مفيش امتناع
        ومفيش نتيجة جزئية بتتقدّم كاملة.
        """
        decision = Decision(
            status=STATUS_ANALYSIS_FAILED,
            reason_code=REASON_DEADLINE_EXCEEDED,
            extraction_failures=(),
            detail=(
                "The analysis exceeded its time budget before the deterministic "
                f"decision was complete (stage: {exc.stage})."
            ),
        )
        return PipelineResult(
            analysis_id=pipeline_input.analysis_id,
            observations=observations,
            evidence_list=[],
            hypotheses=[],
            decision=decision,
            extraction=extraction,
        )

    def _run_extraction(self, pipeline_input: PipelineInput, deadline=None):
        """
        كل extractor معزول: استثناء واحد بيتسجّل باسمه ومصدره، والباقي
        بيكمّل. مفيش تحويل صامت لفشل استخلاص لنتيجة فاضية ناجحة.

        بيرجّع (observations, failures, extraction_outcomes, run_count, succeeded).
        """
        id_generator = ObservationIdGenerator()
        all_observations: List[Observation] = []
        failures: List[ExtractionFailure] = []
        outcomes: List[dict] = []
        run = 0
        succeeded = 0
        stopped = False

        for source_name, raw_content in pipeline_input.sources.items():
            extractor_classes = registry.get_extractor_classes_for_source(source_name)
            context = ExtractionContext(
                analysis_id=pipeline_input.analysis_id,
                raw_content=redact_text(raw_content),
                id_generator=id_generator,
            )
            for extractor_cls in extractor_classes:
                extractor = extractor_cls()
                extractor_id = getattr(extractor_cls, "EXTRACTOR_ID", extractor_cls.__name__)
                if stopped:
                    outcomes.append(
                        _outcome(extractor_id, source_name, EXTRACTION_CANCELLED)
                    )
                    continue
                if deadline is not None:
                    try:
                        deadline.check(extractor_id)
                    except DeadlineExceeded:
                        stopped = True
                        outcomes.append(
                            _outcome(extractor_id, source_name, EXTRACTION_CANCELLED)
                        )
                        continue
                run += 1
                try:
                    produced = extractor.extract(context)
                except Exception as exc:  # noqa: BLE001 - العزل مقصود هنا
                    failure = ExtractionFailure(
                        extractor_id=extractor_id,
                        source=source_name,
                        error_type=type(exc).__name__,
                        message=str(exc)[:200],
                    )
                    failures.append(failure)
                    outcomes.append(
                        _outcome(
                            extractor_id,
                            source_name,
                            EXTRACTION_FAILED,
                            error_type=failure.error_type,
                            message=failure.message,
                        )
                    )
                    continue
                succeeded += 1
                all_observations.extend(produced)
                outcomes.append(
                    _outcome(
                        extractor_id,
                        source_name,
                        EXTRACTION_COMPLETED_WITH_EVIDENCE
                        if produced
                        else EXTRACTION_COMPLETED_WITHOUT_EVIDENCE,
                        observations=len(produced),
                    )
                )

        # extractors مسجّلين لمصادر مش موجودة في الطلب: skipped صريح، مش غياب.
        for source_name in VALID_SOURCES:
            if source_name in pipeline_input.sources:
                continue
            for extractor_cls in registry.get_extractor_classes_for_source(source_name):
                extractor_id = getattr(extractor_cls, "EXTRACTOR_ID", extractor_cls.__name__)
                outcomes.append(_outcome(extractor_id, source_name, EXTRACTION_SKIPPED))

        return all_observations, failures, tuple(outcomes), run, succeeded

    def resolve_severity(self, failure_type_id: str, context: Dict[str, object]) -> str:
        default_severity = self._taxonomy_index[failure_type_id]["default_severity"]
        return self._rule_engine.resolve_severity(failure_type_id, context, default_severity)

    def compute_confidence(self, raw_score: float) -> float:
        return self._scoring_engine.compute_confidence(raw_score)


def _outcome(
    extractor_id: str,
    source: str,
    outcome: str,
    *,
    error_type: Optional[str] = None,
    message: Optional[str] = None,
    observations: Optional[int] = None,
) -> dict:
    entry = {"extractor_id": extractor_id, "source": source, "outcome": outcome}
    if error_type is not None:
        entry["error_type"] = error_type
    if message is not None:
        entry["message"] = message
    if observations is not None:
        entry["observations"] = observations
    return entry
