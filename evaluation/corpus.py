"""تحميل والتحقق من الـcorpus المُعنوَن للحوادث.

الـcorpus بيانات ثابتة في git: كل حادثة في مجلد باسم معرّفها، فيه
``incident.json`` وملف نصي لكل مصدر. مفيش شبكة، مفيش git، ومفيش توليد
وقت التشغيل، فالنتيجة قابلة للتكرار حرفيًا.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from extractors.base import VALID_OBSERVATION_KINDS
from extractors.registry import VALID_SOURCES

CORPUS_SCHEMA_VERSION = 1
CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
INCIDENTS_DIR = CORPUS_DIR / "incidents"
INCIDENT_FILE_NAME = "incident.json"

VALID_ENVIRONMENTS: Tuple[str, ...] = ("local", "staging", "production")
VALID_OUTCOMES: Tuple[str, ...] = ("diagnose", "abstain")

_FAILURE_TYPE_PATTERN = re.compile(r"^FT\d{3}$")
_KEY_EVIDENCE_FIELDS: Tuple[str, ...] = ("source", "kind", "file", "line")
_MIN_RATIONALE_LENGTH = 20


class CorpusValidationError(ValueError):
    """خطأ في بنية الـcorpus، بيجمع كل المشاكل مش أول واحدة بس."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems: Tuple[str, ...] = tuple(problems)
        joined = "\n".join(f"- {problem}" for problem in self.problems)
        super().__init__(f"الـcorpus فيه {len(self.problems)} مشكلة:\n{joined}")


@dataclass(frozen=True)
class Expected:
    outcome: str
    failure_type_id: Optional[str]
    root_cause_label: Optional[str]
    key_evidence: Tuple[Mapping[str, object], ...]


@dataclass(frozen=True)
class Incident:
    incident_id: str
    description: str
    environment: str
    sources: Mapping[str, str]
    expected: Expected
    rationale: str
    tags: Tuple[str, ...]
    path: Path


def load_corpus(
    incidents_dir: Optional[Path] = None,
    taxonomy_index: Optional[Mapping[str, dict]] = None,
) -> List[Incident]:
    """يقرأ كل الحوادث ويرجّعها مرتبة بالمعرّف، أو يرفع CorpusValidationError."""
    base_dir = Path(incidents_dir) if incidents_dir is not None else INCIDENTS_DIR
    problems: List[str] = []

    if not base_dir.is_dir():
        raise CorpusValidationError([f"مجلد الحوادث غير موجود: {base_dir}"])

    incident_dirs = sorted(child for child in base_dir.iterdir() if child.is_dir())
    if not incident_dirs:
        raise CorpusValidationError([f"مفيش أي حادثة في: {base_dir}"])

    incidents: List[Incident] = []
    for incident_dir in incident_dirs:
        incident = _load_incident(incident_dir, problems, taxonomy_index)
        if incident is not None:
            incidents.append(incident)

    seen: Dict[str, Path] = {}
    for incident in incidents:
        if incident.incident_id in seen:
            problems.append(
                f"معرّف حادثة مكرر '{incident.incident_id}' في "
                f"{seen[incident.incident_id].name} و{incident.path.name}"
            )
        else:
            seen[incident.incident_id] = incident.path

    if problems:
        raise CorpusValidationError(problems)

    return sorted(incidents, key=lambda incident: incident.incident_id)


def check_coverage(
    incidents: Sequence[Incident],
    taxonomy_index: Mapping[str, dict],
    minimum_incidents: int = 30,
) -> List[str]:
    """يتأكد إن التغطية كاملة: كل نوع في الـtaxonomy عنده حادثة بالناتج المتوقع الصح."""
    problems: List[str] = []

    if len(incidents) < minimum_incidents:
        problems.append(
            f"عدد الحوادث {len(incidents)} أقل من الحد الأدنى {minimum_incidents}"
        )

    for failure_type_id, entry in sorted(taxonomy_index.items()):
        status = entry.get("status")
        if status not in ("implemented", "planned"):
            problems.append(
                f"النوع {failure_type_id} مالوش status معروف في الـtaxonomy "
                f"(status={status!r})، فمش ممكن نتحقق من التغطية"
            )
            continue

        if status == "implemented":
            diagnose_incidents = [
                incident
                for incident in incidents
                if incident.expected.outcome == "diagnose"
                and incident.expected.failure_type_id == failure_type_id
            ]
            if not diagnose_incidents:
                problems.append(
                    f"النوع المدعوم {failure_type_id} مفيش له أي حادثة expected=diagnose"
                )
            continue

        abstain_incidents = [
            incident
            for incident in incidents
            if incident.expected.outcome == "abstain"
            and _type_tag(failure_type_id) in incident.tags
        ]
        if not abstain_incidents:
            problems.append(
                f"النوع غير المدعوم {failure_type_id} (status={status}) مفيش له "
                "حادثة expected=abstain موسومة بـ"
                f"'{_type_tag(failure_type_id)}'، فمش هنقدر نقيس false diagnosis عليه"
            )

    return problems


def _type_tag(failure_type_id: str) -> str:
    """الوسم اللي بيربط حادثة امتناع بنوع غير مدعوم (ft004 مثلًا)."""
    return failure_type_id.lower()


def _load_incident(
    incident_dir: Path,
    problems: List[str],
    taxonomy_index: Optional[Mapping[str, dict]],
) -> Optional[Incident]:
    incident_file = incident_dir / INCIDENT_FILE_NAME
    label = incident_dir.name

    if not incident_file.is_file():
        problems.append(f"{label}: مفيش ملف {INCIDENT_FILE_NAME}")
        return None

    try:
        payload = json.loads(incident_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        problems.append(f"{label}: {INCIDENT_FILE_NAME} مش JSON صالح ({exc})")
        return None

    if not isinstance(payload, dict):
        problems.append(f"{label}: {INCIDENT_FILE_NAME} لازم يكون object")
        return None

    if payload.get("schema_version") != CORPUS_SCHEMA_VERSION:
        problems.append(
            f"{label}: schema_version لازم يكون {CORPUS_SCHEMA_VERSION} "
            f"بدل {payload.get('schema_version')!r}"
        )

    incident_id = payload.get("id")
    if not isinstance(incident_id, str) or not incident_id.strip():
        problems.append(f"{label}: حقل id مطلوب ونص غير فاضي")
        incident_id = label
    elif incident_id != label:
        problems.append(
            f"{label}: id '{incident_id}' لازم يطابق اسم المجلد '{label}'"
        )

    description = payload.get("description")
    if not isinstance(description, str) or not description.strip():
        problems.append(f"{label}: description مطلوب ونص غير فاضي")

    environment = payload.get("environment")
    if environment not in VALID_ENVIRONMENTS:
        problems.append(
            f"{label}: environment '{environment}' غير صالح، المسموح: {VALID_ENVIRONMENTS}"
        )

    rationale = payload.get("rationale")
    if not isinstance(rationale, str) or len(rationale.strip()) < _MIN_RATIONALE_LENGTH:
        problems.append(
            f"{label}: rationale مطلوب ({_MIN_RATIONALE_LENGTH} حرف على الأقل) "
            "لأنه اللي بيمنع corpus بلا معنى"
        )

    tags = _validate_tags(label, payload.get("tags"), problems)
    sources = _load_sources(incident_dir, label, payload.get("sources"), problems)
    expected = _load_expected(label, payload.get("expected"), taxonomy_index, problems)

    if not isinstance(description, str) or not isinstance(environment, str) or expected is None:
        return None

    return Incident(
        incident_id=incident_id,
        description=description,
        environment=environment,
        sources=sources,
        expected=expected,
        rationale=rationale,
        tags=tags,
        path=incident_dir,
    )


def _validate_tags(
    label: str, raw_tags: object, problems: List[str]
) -> Tuple[str, ...]:
    if raw_tags is None:
        return ()
    if not isinstance(raw_tags, list):
        problems.append(f"{label}: tags لازم تكون list")
        return ()
    tags: List[str] = []
    for tag in raw_tags:
        if not isinstance(tag, str) or not tag.strip():
            problems.append(f"{label}: كل tag لازم يكون نص غير فاضي")
            continue
        if tag in tags:
            problems.append(f"{label}: tag مكرر '{tag}'")
            continue
        tags.append(tag)
    return tuple(tags)


def _load_sources(
    incident_dir: Path, label: str, raw_sources: object, problems: List[str]
) -> Dict[str, str]:
    sources: Dict[str, str] = {}
    if not isinstance(raw_sources, dict) or not raw_sources:
        problems.append(f"{label}: sources مطلوب وفيه مصدر واحد على الأقل")
        return sources

    for source_name, relative_path in raw_sources.items():
        if source_name not in VALID_SOURCES:
            problems.append(
                f"{label}: source '{source_name}' غير صالح، المسموح: {VALID_SOURCES}"
            )
            continue
        if not isinstance(relative_path, str) or not relative_path.strip():
            problems.append(f"{label}: مسار ملف المصدر '{source_name}' لازم يكون نص")
            continue
        if Path(relative_path).is_absolute() or ".." in Path(relative_path).parts:
            problems.append(
                f"{label}: مسار المصدر '{relative_path}' لازم يكون نسبي وجوه مجلد الحادثة"
            )
            continue
        fixture_path = incident_dir / relative_path
        if not fixture_path.is_file():
            problems.append(f"{label}: ملف المصدر غير موجود '{relative_path}'")
            continue
        text = fixture_path.read_text(encoding="utf-8")
        if not text.strip():
            problems.append(f"{label}: ملف المصدر فاضي '{relative_path}'")
            continue
        sources[source_name] = text

    return sources


def _load_expected(
    label: str,
    raw_expected: object,
    taxonomy_index: Optional[Mapping[str, dict]],
    problems: List[str],
) -> Optional[Expected]:
    if not isinstance(raw_expected, dict):
        problems.append(f"{label}: expected مطلوب وobject")
        return None

    outcome = raw_expected.get("outcome")
    if outcome not in VALID_OUTCOMES:
        problems.append(
            f"{label}: expected.outcome '{outcome}' غير صالح، المسموح: {VALID_OUTCOMES}"
        )
        return None

    failure_type_id = raw_expected.get("failure_type")
    root_cause_label = raw_expected.get("root_cause_label")

    if outcome == "diagnose":
        if not isinstance(failure_type_id, str) or not _FAILURE_TYPE_PATTERN.match(failure_type_id):
            problems.append(
                f"{label}: expected=diagnose لازم يحدد failure_type بصيغة FTxxx"
            )
            failure_type_id = None
        elif taxonomy_index is not None and failure_type_id not in taxonomy_index:
            problems.append(
                f"{label}: failure_type '{failure_type_id}' مش موجود في الـtaxonomy"
            )
        if root_cause_label is not None and (
            not isinstance(root_cause_label, str) or not root_cause_label.strip()
        ):
            problems.append(f"{label}: root_cause_label لازم يكون نص غير فاضي أو غايب")
    else:
        if failure_type_id is not None:
            problems.append(
                f"{label}: expected=abstain مينفعش يحدد failure_type "
                f"('{failure_type_id}')؛ الامتناع قرار مستقل"
            )
        if root_cause_label is not None:
            problems.append(f"{label}: expected=abstain مينفعش يحدد root_cause_label")

    key_evidence = _validate_key_evidence(
        label, raw_expected.get("key_evidence"), outcome, problems
    )

    return Expected(
        outcome=outcome,
        failure_type_id=failure_type_id,
        root_cause_label=root_cause_label,
        key_evidence=key_evidence,
    )


def _validate_key_evidence(
    label: str, raw_key_evidence: object, outcome: str, problems: List[str]
) -> Tuple[Mapping[str, object], ...]:
    if raw_key_evidence is None:
        raw_key_evidence = []
    if not isinstance(raw_key_evidence, list):
        problems.append(f"{label}: expected.key_evidence لازم تكون list")
        return ()

    if outcome == "abstain" and raw_key_evidence:
        problems.append(
            f"{label}: expected=abstain مينفعش يطلب key_evidence، "
            "لأنه معناه إننا مستنيين أدلة من حادثة المفروض ملهاش عطل"
        )
        return ()

    entries: List[Mapping[str, object]] = []
    for index, raw_entry in enumerate(raw_key_evidence):
        where = f"{label}: expected.key_evidence[{index}]"
        if not isinstance(raw_entry, dict):
            problems.append(f"{where} لازم يكون object")
            continue
        unknown = sorted(set(raw_entry) - set(_KEY_EVIDENCE_FIELDS))
        if unknown:
            problems.append(f"{where} فيه حقول غير معروفة: {unknown}")
            continue
        source_name = raw_entry.get("source")
        if source_name not in VALID_SOURCES:
            problems.append(f"{where}.source '{source_name}' غير صالح")
            continue
        kind = raw_entry.get("kind")
        if kind is not None and kind not in VALID_OBSERVATION_KINDS:
            problems.append(f"{where}.kind '{kind}' غير صالح")
            continue
        file_name = raw_entry.get("file")
        if file_name is not None and (not isinstance(file_name, str) or not file_name.strip()):
            problems.append(f"{where}.file لازم يكون نص غير فاضي")
            continue
        line_number = raw_entry.get("line")
        if line_number is not None and (
            not isinstance(line_number, int) or isinstance(line_number, bool) or line_number < 1
        ):
            problems.append(f"{where}.line لازم يكون رقم صحيح موجب")
            continue
        entries.append(dict(raw_entry))

    return tuple(entries)
