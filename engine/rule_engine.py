from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Sequence, Tuple

from config.rules_config import RulesConfig
from engine.decision import (
    STATUS_ABSTAINED,
    STATUS_DIAGNOSED,
    STATUS_UNSUPPORTED,
    Decision,
    REASON_AMBIGUOUS_EVIDENCE,
    REASON_CONFLICTING_EVIDENCE,
    REASON_INCOMPLETE_ANALYSIS,
    REASON_INSUFFICIENT_EVIDENCE,
    REASON_NO_MATCHING_EVIDENCE,
    REASON_UNSUPPORTED_FAILURE_TYPE,
    ExtractionFailure,
    human_detail,
)

Evidence = Dict[str, object]

POLARITY_SUPPORTS = "supports"
POLARITY_CONTRADICTS = "contradicts"
PROVEN_CONTEXT_KINDS: Tuple[str, ...] = ("production", "test_failed")


@dataclass(frozen=True)
class HypothesisLink:
    evidence_id: str
    relation: str


@dataclass(frozen=True)
class Hypothesis:
    id: str
    analysis_id: str
    schema_version: int
    failure_type_id: str
    label: str
    description: str
    links: List[HypothesisLink]
    score: float
    status: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "id": self.id,
            "analysis_id": self.analysis_id,
            "schema_version": self.schema_version,
            "failure_type_id": self.failure_type_id,
            "label": self.label,
            "description": self.description,
            "links": [{"evidence_id": l.evidence_id, "relation": l.relation} for l in self.links],
            "score": self.score,
            "status": self.status,
        }


class RuleEngineError(ValueError):
    pass


class RuleEngine:
    def __init__(self, rules_config: RulesConfig) -> None:
        self._config = rules_config
        self._hypothesis_rules: Dict[str, dict] = rules_config.hypothesis_rules
        self._corroboration_rules: dict = rules_config.corroboration_rules
        self._decision_rules: dict = rules_config.decision_rules
        self._severity_policy: dict = rules_config.severity_policy
        self._hypotheses_catalog: Dict[str, dict] = rules_config.hypotheses_catalog
        self._classification_rules: List[dict] = rules_config.classification_rules
        self._sufficiency_policy: dict = rules_config.sufficiency_policy
        self._public_id_to_key: Dict[str, str] = {
            entry["public_id"]: key for key, entry in self._hypotheses_catalog.items()
        }
        # لا يوجد أي تحقق بنيوي هنا — RulesConfig.from_dict/from_file يضمن
        # أن public_id لكل فرضية موجود، صالح، وفريد قبل وصول الكائن لهذا
        # الملف، فلا داعي لتكرار التحقق في كل طبقة تستهلك RulesConfig.

    def build_hypotheses(self, analysis_id: str, evidence_list: List[Evidence]) -> List[Hypothesis]:
        supporting = [e for e in evidence_list if _polarity(e) == POLARITY_SUPPORTS]
        if not supporting:
            return []

        links_by_hypothesis, raw_scores = self._accumulate_scores(supporting)

        hypotheses = [
            self._build_hypothesis(
                analysis_id=analysis_id,
                hypothesis_id=hyp_id,
                links=links_by_hypothesis[hyp_id],
                raw_score=raw_scores[hyp_id],
            )
            for hyp_id in raw_scores
        ]

        return self._apply_decision_rules(hypotheses)

    # ------------------------------------------------------------------
    # القرار الموحّد: الوجود ≠ الكفاية، والترتيب ≠ إثبات
    # ------------------------------------------------------------------

    def decide(
        self,
        analysis_id: str,
        evidence_list: List[Evidence],
        *,
        extraction_failures: Sequence[ExtractionFailure] = (),
        observations_present: bool = False,
        unmapped_observations: bool = False,
    ) -> Decision:
        """
        بيحوّل الأدلة لقرار واحد صريح. الترتيب بيحصل في build_hypotheses،
        والكفاية والتناقض والغموض بيتقرروا هنا — في مكان واحد بس.
        """
        failures = tuple(extraction_failures)
        supporting = [e for e in evidence_list if _polarity(e) == POLARITY_SUPPORTS]
        contradicting = [e for e in evidence_list if _polarity(e) == POLARITY_CONTRADICTS]
        hypotheses = self.build_hypotheses(analysis_id, evidence_list)

        if not hypotheses:
            status = STATUS_ABSTAINED
            if not supporting and not contradicting:
                if failures:
                    reason = REASON_INCOMPLETE_ANALYSIS
                elif not observations_present:
                    reason = REASON_NO_MATCHING_EVIDENCE
                elif unmapped_observations:
                    # نوع العطل نفسه خارج التصنيف المدعوم: مش امتناع،
                    # ده مدخل غير مدعوم (status=unsupported, exit 3).
                    reason = REASON_UNSUPPORTED_FAILURE_TYPE
                    status = STATUS_UNSUPPORTED
                else:
                    # النوع مدعوم والقاعدة موجودة، بس شروطها ما اتحققتش.
                    reason = REASON_INSUFFICIENT_EVIDENCE
            else:
                reason = REASON_NO_MATCHING_EVIDENCE
                if failures:
                    reason = REASON_INCOMPLETE_ANALYSIS
            return Decision(
                status=status,
                reason_code=reason,
                sufficiency_detail={
                    REASON_INCOMPLETE_ANALYSIS: "extraction_incomplete",
                    REASON_NO_MATCHING_EVIDENCE: "no_matching_evidence",
                    REASON_UNSUPPORTED_FAILURE_TYPE: "unsupported_failure_type",
                    REASON_INSUFFICIENT_EVIDENCE: "min_supporting_evidence",
                }.get(reason, ""),
                candidates=(),
                supporting_ids=tuple(str(e["id"]) for e in supporting),
                contradicting_ids=tuple(str(e["id"]) for e in contradicting),
                extraction_failures=failures,
                detail=human_detail(reason),
            )

        ranked = list(hypotheses)
        top = ranked[0]
        second_score = ranked[1].score if len(ranked) > 1 else 0.0
        top_key = self._public_id_to_key.get(top.id, top.id)
        policy = self._policy_for(top_key)
        evidence_by_id = {str(e["id"]): e for e in evidence_list}
        top_supporting = [
            evidence_by_id[link.evidence_id]
            for link in top.links
            if link.relation == POLARITY_SUPPORTS and link.evidence_id in evidence_by_id
        ]

        reason: Optional[str] = None
        sufficiency_detail = ""

        independent_supporting = _independent_evidence(top_supporting)
        if len(independent_supporting) < int(policy["min_supporting_evidence"]):
            reason = REASON_INSUFFICIENT_EVIDENCE
            sufficiency_detail = "min_supporting_evidence"
        elif policy["requires_proven_context"] and not any(
            str(e.get("data", {}).get("context_kind")) in PROVEN_CONTEXT_KINDS
            for e in top_supporting
        ):
            reason = REASON_INSUFFICIENT_EVIDENCE
            sufficiency_detail = "proven_context_missing"

        if reason is None:
            decisive_negative = [
                e
                for e in contradicting
                if e.get("target_hypothesis_id") == top_key
                and float(e.get("weight", 0.0))
                >= float(policy["min_negative_weight_ratio"]) * float(top.score)
            ]
            if decisive_negative:
                reason = REASON_CONFLICTING_EVIDENCE
                sufficiency_detail = "decisive_contradiction"

        if reason is None:
            min_gap = float(self._decision_rules["min_gap_between_top_two"])
            if len(ranked) > 1 and (top.score - second_score) < min_gap:
                reason = REASON_AMBIGUOUS_EVIDENCE
                sufficiency_detail = "min_gap"

        if reason is None and top.score < float(self._decision_rules["min_score_to_select"]):
            reason = REASON_INSUFFICIENT_EVIDENCE
            sufficiency_detail = "min_score"

        if reason is not None and failures and reason == REASON_INSUFFICIENT_EVIDENCE:
            reason = REASON_INCOMPLETE_ANALYSIS
            sufficiency_detail = "extraction_incomplete"

        supporting_ids = tuple(str(e["id"]) for e in supporting)
        contradicting_ids = tuple(str(e["id"]) for e in contradicting)

        if reason is None:
            return Decision(
                status=STATUS_DIAGNOSED,
                reason_code=None,
                selected=top,
                candidates=ranked,
                supporting_ids=supporting_ids,
                contradicting_ids=contradicting_ids,
                extraction_failures=failures,
                detail=f"Selected {top.failure_type_id} ({top.label}) with score {top.score}.",
            )

        demoted = [
            replace(hyp, status="low_confidence") if hyp.status == "selected" else hyp
            for hyp in ranked
        ]
        return Decision(
            status=STATUS_ABSTAINED,
            reason_code=reason,
            sufficiency_detail=sufficiency_detail,
            selected=None,
            candidates=demoted,
            supporting_ids=supporting_ids,
            contradicting_ids=contradicting_ids,
            extraction_failures=failures,
            detail=human_detail(reason),
        )

    def _policy_for(self, hypothesis_key: str) -> Dict[str, object]:
        defaults = dict(self._sufficiency_policy["defaults"])
        defaults.update(self._sufficiency_policy.get("per_hypothesis", {}).get(hypothesis_key, {}))
        return defaults

    def _accumulate_scores(self, evidence_list: List[Evidence]):
        links_by_hypothesis: Dict[str, List[HypothesisLink]] = {}
        raw_scores: Dict[str, float] = {}

        # يتتبع ما إذا كانت هذه الفرضية قد استلمت بالفعل دليلها الأساسي
        # (أول دليل يصلها من أي classification_rule)، بصرف النظر عن هوية
        # تلك القاعدة. أي دليل يصل بعد ذلك للفرضية نفسها يُعامَل كدليل
        # تعزيز، بوزنه الخاص المُشتق من classification_rule_id الخاص به.
        has_received_base_evidence: Dict[str, bool] = {}
        # مجموع أوزان التعزيز المستهلكة لكل فرضية. السقف
        # (max_total_additional_weight) يمنع حادثة واحدة فيها عدة أدلة من
        # رفع الثقة إلى 1.0: الأدلة الإضافية تتقاسم ميزانية واحدة.
        corroboration_used: Dict[str, float] = {}
        max_total_corroboration = float(self._corroboration_rules["max_total_additional_weight"])

        for evidence in evidence_list:
            failure_type_id = evidence["failure_type_id"]
            classification_rule_id = evidence["classification_rule_id"]

            rule = self._hypothesis_rules.get(failure_type_id)
            if rule is None:
                continue

            for link_rule in rule["links"]:
                hypothesis_id = link_rule["hypothesis_id"]
                relation = link_rule["relation"]
                base_weight = float(link_rule["weight"])

                is_first_for_hypothesis = not has_received_base_evidence.get(hypothesis_id, False)
                has_received_base_evidence[hypothesis_id] = True

                if is_first_for_hypothesis:
                    weight = base_weight
                else:
                    configured_weight = float(
                        self._corroboration_rules["additional_evidence_weight"].get(
                            classification_rule_id, 0.0
                        )
                    )
                    already_used = corroboration_used.get(hypothesis_id, 0.0)
                    remaining_budget = max(0.0, max_total_corroboration - already_used)
                    weight = min(configured_weight, remaining_budget)
                    corroboration_used[hypothesis_id] = already_used + weight

                signed_weight = weight if relation == "supports" else -weight
                raw_scores[hypothesis_id] = raw_scores.get(hypothesis_id, 0.0) + signed_weight

                links_by_hypothesis.setdefault(hypothesis_id, []).append(
                    HypothesisLink(evidence_id=evidence["id"], relation=relation)
                )

        return links_by_hypothesis, raw_scores

    def _build_hypothesis(self, *, analysis_id, hypothesis_id, links, raw_score) -> Hypothesis:
        catalog_entry = self._hypotheses_catalog.get(hypothesis_id)
        if catalog_entry is None:
            raise RuleEngineError(
                f"hypothesis_id '{hypothesis_id}' غير موجود في hypotheses_catalog."
            )

        clamp = self._decision_rules["score_clamp"]
        clamped_score = max(clamp["min"], min(clamp["max"], raw_score))

        return Hypothesis(
            id=catalog_entry["public_id"],
            analysis_id=analysis_id,
            schema_version=1,
            failure_type_id=catalog_entry["failure_type_id"],
            label=catalog_entry["label"],
            description=catalog_entry["description"],
            links=links,
            score=round(clamped_score, 4),
            status="candidate",
        )

    def _apply_decision_rules(self, hypotheses: List[Hypothesis]) -> List[Hypothesis]:
        if not hypotheses:
            return []

        sorted_hypotheses = sorted(hypotheses, key=lambda h: h.score, reverse=True)
        top = sorted_hypotheses[0]
        second_score = sorted_hypotheses[1].score if len(sorted_hypotheses) > 1 else 0.0

        min_score = self._decision_rules["min_score_to_select"]
        min_gap = self._decision_rules["min_gap_between_top_two"]

        gap = top.score - second_score

        if top.score < min_score:
            top_status = "low_confidence"
        elif gap < min_gap and len(sorted_hypotheses) > 1:
            top_status = "low_confidence"
        else:
            top_status = "selected"

        result: List[Hypothesis] = []
        for hyp in sorted_hypotheses:
            if hyp is top:
                status = top_status
            else:
                status = "low_confidence" if top_status == "low_confidence" else "rejected"
            result.append(
                Hypothesis(
                    id=hyp.id,
                    analysis_id=hyp.analysis_id,
                    schema_version=hyp.schema_version,
                    failure_type_id=hyp.failure_type_id,
                    label=hyp.label,
                    description=hyp.description,
                    links=hyp.links,
                    score=hyp.score,
                    status=status,
                )
            )

        return result

    def resolve_severity(self, failure_type_id: str, context: Dict[str, object], default_severity: str) -> str:
        current_severity = default_severity

        for rule in self._severity_policy["escalation_rules"]:
            if self._matches_condition(rule["when"], failure_type_id, context):
                current_severity = rule["set_severity"]

        return current_severity

    @staticmethod
    def _matches_condition(when: Dict[str, object], failure_type_id: str, context: Dict[str, object]) -> bool:
        for key, expected_value in when.items():
            if key == "failure_type_id":
                if failure_type_id != expected_value:
                    return False
            elif key.startswith("context."):
                context_key = key.split(".", 1)[1]
                if context.get(context_key) != expected_value:
                    return False
        return True


def _polarity(evidence: Evidence) -> str:
    """الدليل المؤيد افتراضيًا؛ الدليل المعاكس لازم يقولها صريح."""
    return str(evidence.get("polarity", POLARITY_SUPPORTS))


def _independent_evidence(evidence_list: Sequence[Evidence]) -> List[Evidence]:
    """
    الدليل المكرر أو المرتبط مش تعزيز مستقل. الهوية هنا: نفس القاعدة على
    نفس الموقع بنفس البيانات = نفس الدليل، حتى لو وصل بمعرّفين مختلفين.
    """
    seen: set[str] = set()
    independent: List[Evidence] = []
    for evidence in evidence_list:
        fingerprint = json.dumps(
            {
                "rule": evidence.get("classification_rule_id"),
                "failure_type_id": evidence.get("failure_type_id"),
                "location": evidence.get("data", {}).get("file"),
                "line": evidence.get("data", {}).get("line"),
                "data": evidence.get("data"),
            },
            sort_keys=True,
            ensure_ascii=False,
            default=str,
        )
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        independent.append(evidence)
    return independent
