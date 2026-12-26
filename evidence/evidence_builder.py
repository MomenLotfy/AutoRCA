from __future__ import annotations

import datetime as dt
import json
import re
from typing import Dict, List, Optional

from extractors.base import Observation
from config.rules_config import RulesConfig

PRODUCER_ID = "evidence_builder"
PRODUCER_VERSION = "1.1.0"

POLARITY_SUPPORTS = "supports"
POLARITY_CONTRADICTS = "contradicts"


class EvidenceBuilderError(ValueError):
    pass


class EvidenceIdGenerator:
    def __init__(self, start: int = 1) -> None:
        if start < 1:
            raise ValueError("start يجب أن يكون 1 أو أكبر.")
        self._counter = start

    def next_id(self) -> str:
        current = self._counter
        self._counter += 1
        return f"E{current}"


class EvidenceBuilder:
    def __init__(self, rules_config: RulesConfig, taxonomy_index: Dict[str, dict]) -> None:
        self._rules = rules_config.classification_rules
        self._contradiction_rules = rules_config.contradiction_rules
        self._taxonomy_index = taxonomy_index

    def build_evidence(
        self,
        analysis_id: str,
        observations: List[Observation],
        id_generator: Optional[EvidenceIdGenerator] = None,
    ) -> List[dict]:
        id_generator = id_generator or EvidenceIdGenerator()
        evidence_list: List[dict] = []
        # بصمة كل دليل تم قبوله بالفعل. نفس الحقيقة (نفس الملف ونفس السطر
        # ونفس البيانات لنفس نوع العطل) قد تصل من أكثر من Observation أو من
        # أكثر من قاعدة تصنيف، وتكرارها كان يضاعف الترجيح بصمت.
        seen_fingerprints: set[str] = set()

        for observation in observations:
            matching_rule = self._find_matching_rule(observation)
            if matching_rule is None:
                continue

            failure_type_id = matching_rule["produces_failure_type_id"]
            taxonomy_entry = self._taxonomy_index.get(failure_type_id)
            if taxonomy_entry is None:
                raise EvidenceBuilderError(
                    f"classification_rule '{matching_rule['id']}' تنتج "
                    f"failure_type_id='{failure_type_id}' غير موجود في taxonomy_index."
                )

            fingerprint = self._fingerprint(observation, failure_type_id)
            if fingerprint in seen_fingerprints:
                continue
            seen_fingerprints.add(fingerprint)

            evidence_list.append(
                {
                    "id": id_generator.next_id(),
                    "analysis_id": analysis_id,
                    "schema_version": 1,
                    "observation_id": observation.id,
                    "failure_type_id": failure_type_id,
                    "classification_rule_id": matching_rule["id"],
                    "type": taxonomy_entry["type"],
                    "source": observation.source,
                    "classification_method": matching_rule["classification_method"],
                    "producer_id": PRODUCER_ID,
                    "producer_version": PRODUCER_VERSION,
                    "data": dict(observation.data),
                    "raw_reference": observation.raw_reference,
                    "extracted_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "polarity": POLARITY_SUPPORTS,
                    "target_hypothesis_id": None,
                }
            )

        evidence_list.extend(
            self._build_contradicting_evidence(
                analysis_id=analysis_id,
                observations=observations,
                id_generator=id_generator,
                seen_fingerprints=seen_fingerprints,
            )
        )

        return evidence_list

    def _build_contradicting_evidence(
        self,
        *,
        analysis_id: str,
        observations: List[Observation],
        id_generator: EvidenceIdGenerator,
        seen_fingerprints: set[str],
    ) -> List[dict]:
        """
        الدليل المعاكس (contradicts): إشارة ليها إسناد واضح (observation +
        قاعدة معاكسة + مصدر) بتقول إن فرضية معيّنة مش صحيحة. مش نوع فشل،
        ومش بتصدر تشخيص، وبتتعامل بنفس تحقق الشروط بتاع الأدلة المؤيدة.
        """
        contradicting: List[dict] = []
        if not self._contradiction_rules:
            return contradicting

        for observation in observations:
            for rule in self._contradiction_rules:
                if rule["observation_kind"] != observation.kind:
                    continue
                if rule["source"] != observation.source:
                    continue
                if not self._conditions_match(rule.get("conditions", []), observation):
                    continue

                fingerprint = json.dumps(
                    {
                        "rule": rule["id"],
                        "hypothesis": rule["hypothesis_id"],
                        "file": observation.location.file,
                        "line": observation.location.line,
                        "data": observation.data,
                    },
                    sort_keys=True,
                    ensure_ascii=False,
                    default=str,
                )
                if fingerprint in seen_fingerprints:
                    continue
                seen_fingerprints.add(fingerprint)

                contradicting.append(
                    {
                        "id": id_generator.next_id(),
                        "analysis_id": analysis_id,
                        "schema_version": 1,
                        "observation_id": observation.id,
                        "failure_type_id": None,
                        "classification_rule_id": rule["id"],
                        "type": "contradicting_evidence",
                        "source": observation.source,
                        "classification_method": rule.get("classification_method", "rule"),
                        "producer_id": PRODUCER_ID,
                        "producer_version": PRODUCER_VERSION,
                        "data": dict(observation.data),
                        "raw_reference": observation.raw_reference,
                        "extracted_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                        "polarity": POLARITY_CONTRADICTS,
                        "target_hypothesis_id": rule["hypothesis_id"],
                        "weight": float(rule["weight"]),
                    }
                )
        return contradicting

    @staticmethod
    def _fingerprint(observation: Observation, failure_type_id: str) -> str:
        """هوية الدليل: نفس العطل، في نفس الموقع، بنفس البيانات = دليل واحد."""
        payload = {
            "failure_type_id": failure_type_id,
            "file": observation.location.file,
            "line": observation.location.line,
            "data": observation.data,
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)

    def _find_matching_rule(self, observation: Observation) -> Optional[dict]:
        for rule in self._rules:
            if rule["observation_kind"] != observation.kind:
                continue
            if rule["source"] != observation.source:
                continue
            if self._conditions_match(rule.get("conditions", []), observation):
                return rule
        return None

    def observation_coverage(self, observations: List[Observation]) -> dict:
        """
        بيفرّق تلات حالات مختلفة كانت كلها بتطلع "مفيش دليل":

        - matched:   الدليل اتولّد فعلًا.
        - near_miss: فيه قاعدة بتغطي النوع والمصدر، بس شروطها ما اتحققتش
                     (مثال: KeyError بدون سياق مُثبت) — النوع مدعوم والدليل ناقص.
        - unmapped:  مفيش قاعدة تغطي النوع/المصدر أصلًا — خارج التصنيف المدعوم.
        """
        matched = near_miss = unmapped = 0
        for observation in observations:
            produced = False
            near = False
            for rule in self._rules:
                if rule["observation_kind"] != observation.kind:
                    continue
                if rule["source"] != observation.source:
                    continue
                if self._conditions_match(rule.get("conditions", []), observation):
                    produced = True
                    break
                near = True
            if produced:
                matched += 1
            elif near:
                near_miss += 1
            else:
                unmapped += 1
        return {"matched": matched, "near_miss": near_miss, "unmapped": unmapped}

    @staticmethod
    def _conditions_match(conditions: List[dict], observation: Observation) -> bool:
        if not conditions:
            return True
        for condition in conditions:
            value = EvidenceBuilder._resolve_field(condition["field"], observation)
            if value is None:
                return False
            if not re.search(condition["matches"], str(value)):
                return False
        return True

    @staticmethod
    def _resolve_field(field_path: str, observation: Observation):
        section, _, key = field_path.partition(".")
        if section == "location":
            return getattr(observation.location, key, None)
        if section == "data":
            return observation.data.get(key)
        raise EvidenceBuilderError(
            f"مسار حقل غير مدعوم في classification_rules: '{field_path}'."
        )
