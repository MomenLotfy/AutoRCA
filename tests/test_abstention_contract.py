"""
tests/test_abstention_contract.py
-----------------------------------------------------------------------------
عقد الامتناع بعد Sprint 7: قرار واحد صريح (status + reason_code)، كفاية
منفصلة عن الترتيب، دليل معاكس حقيقي، عزل فشل الـextractor، وعقد موحّد
بين الـCLI والـweb والتقرير.

الاختبارات دي بتشتغل على الـpipeline الحقيقي والـcorpus الحقيقي — مفيش
mock للقرار نفسه.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import web_app
from config.rules_config import RulesConfig
from engine.decision import (
    EXIT_CODE_BY_STATUS,
    REASON_AMBIGUOUS_EVIDENCE,
    REASON_ANALYSIS_ERROR,
    REASON_CONFLICTING_EVIDENCE,
    REASON_INCOMPLETE_ANALYSIS,
    REASON_INSUFFICIENT_EVIDENCE,
    REASON_NO_MATCHING_EVIDENCE,
    REASON_UNSUPPORTED_FAILURE_TYPE,
    REASON_UNSUPPORTED_PLATFORM,
    STATUS_ABSTAINED,
    STATUS_ANALYSIS_FAILED,
    STATUS_DIAGNOSED,
    STATUS_UNSUPPORTED,
    Decision,
)
from engine.rule_engine import RuleEngine
from evaluation.corpus import load_corpus
from evaluation.harness import (
    RULES_CONFIG_PATH,
    build_pipeline,
    load_taxonomy_entries,
)
from extractors.registry import registry
from pipeline import PipelineInput
from reporting.incident_report_renderer import IncidentReportRenderer

ANALYSIS_ID = "AR20261222-001"

# نفس شكل الـfixture المعتمد: KeyError على os.environ + علامة إنهاء إنتاجية
# في نفس البلوك، فبيصدر FT001 حقيقي (CR006).
MISSING_ENV_DOCKER_OUTPUT = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/db.py", line 23, in connect
api-1  |     dsn = os.environ["DATABASE_URL"]
api-1  | KeyError: 'DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""

PORT_CONFLICT_LINE = "api-1  | Error: listen EADDRINUSE: address already in use :::8000\n"


@pytest.fixture(scope="module")
def pipeline():
    return build_pipeline()


@pytest.fixture(scope="module")
def corpus():
    return {incident.incident_id: incident for incident in load_corpus(taxonomy_index=load_taxonomy_entries())}


def run(pipeline, sources):
    return pipeline.run(PipelineInput(analysis_id=ANALYSIS_ID, sources=sources))


def run_incident(pipeline, corpus, incident_id):
    incident = corpus[incident_id]
    sources = {name: incident.sources[name] for name in sorted(incident.sources)}
    return run(pipeline, sources)


# ---------------------------------------------------------------------------
# 1) عقد القرار
# ---------------------------------------------------------------------------


def test_diagnosed_may_not_carry_a_reason_code():
    with pytest.raises(ValueError):
        Decision(status=STATUS_DIAGNOSED, reason_code=REASON_INSUFFICIENT_EVIDENCE)


def test_abstained_requires_a_known_reason_code():
    with pytest.raises(ValueError):
        Decision(status=STATUS_ABSTAINED)
    with pytest.raises(ValueError):
        Decision(status=STATUS_ABSTAINED, reason_code="SOMETHING_ELSE")


def test_status_maps_to_one_exit_code_each():
    assert EXIT_CODE_BY_STATUS[STATUS_DIAGNOSED] == 0
    assert EXIT_CODE_BY_STATUS[STATUS_ANALYSIS_FAILED] == 1
    assert EXIT_CODE_BY_STATUS[STATUS_ABSTAINED] == 2
    assert EXIT_CODE_BY_STATUS[STATUS_UNSUPPORTED] == 3


def test_decision_dict_is_machine_readable(pipeline, corpus):
    result = run_incident(pipeline, corpus, "INC-DECOY-04")
    payload = result.decision.to_dict()
    assert payload["status"] == STATUS_ABSTAINED
    assert payload["reason_code"] == REASON_CONFLICTING_EVIDENCE
    assert payload["selected"] is None
    assert payload["candidates"] and payload["candidates"][0]["label"] == "port_conflict"
    assert payload["supporting_evidence_ids"]
    assert payload["contradicting_evidence_ids"]


# ---------------------------------------------------------------------------
# 2) سلوك الـcorpus: حماية FT003، وحماية الحالات الخمسة المجهولة السياق
# ---------------------------------------------------------------------------


def test_ft003_incidents_still_diagnose(pipeline, corpus):
    for incident_id in ("INC-FT003-01", "INC-FT003-02", "INC-FT003-03", "INC-FT003-04"):
        decision = run_incident(pipeline, corpus, incident_id).decision
        assert decision.status == STATUS_DIAGNOSED, incident_id
        assert decision.selected.failure_type_id == "FT003", incident_id


def test_unknown_context_stays_an_abstention(pipeline, corpus):
    for incident_id in (
        "INC-FT001-01",
        "INC-FT001-04",
        "INC-FT001-05",
        "INC-FT001-07",
        "INC-FT001-08",
    ):
        decision = run_incident(pipeline, corpus, incident_id).decision
        assert decision.status == STATUS_ABSTAINED, incident_id
        assert decision.reason_code == REASON_INSUFFICIENT_EVIDENCE, incident_id
        assert decision.selected is None, incident_id


def test_decoy_01_is_still_a_correct_abstention(pipeline, corpus):
    decision = run_incident(pipeline, corpus, "INC-DECOY-01").decision
    assert decision.status == STATUS_ABSTAINED
    assert decision.reason_code == REASON_INSUFFICIENT_EVIDENCE


def test_decoy_04_abstains_on_conflict_instead_of_diagnosing(pipeline, corpus):
    result = run_incident(pipeline, corpus, "INC-DECOY-04")
    assert result.decision.status == STATUS_ABSTAINED
    assert result.decision.reason_code == REASON_CONFLICTING_EVIDENCE
    assert result.decision.selected is None
    # الفرضية لسه موجودة كمرشّح مرتب، مش محذوفة.
    assert result.hypotheses and result.hypotheses[0].failure_type_id == "FT003"
    assert result.hypotheses[0].status == "low_confidence"


def test_clean_run_reports_no_matching_evidence(pipeline, corpus):
    decision = run_incident(pipeline, corpus, "INC-ABST-01").decision
    assert decision.reason_code == REASON_NO_MATCHING_EVIDENCE


# ---------------------------------------------------------------------------
# 3) الدليل المعاكس
# ---------------------------------------------------------------------------


def test_contradicting_evidence_carries_attribution(pipeline, corpus):
    result = run_incident(pipeline, corpus, "INC-DECOY-04")
    contradicting = [e for e in result.evidence_list if e.get("polarity") == "contradicts"]
    assert len(contradicting) == 1
    evidence = contradicting[0]
    assert evidence["target_hypothesis_id"] == "RC_port_conflict"
    assert evidence["classification_rule_id"] == "CT001"
    assert evidence["source"] == "docker_output"
    assert evidence["failure_type_id"] is None
    assert evidence["weight"] == pytest.approx(0.60)
    assert evidence["observation_id"].startswith("O")


def test_supporting_evidence_is_marked_supports(pipeline, corpus):
    result = run_incident(pipeline, corpus, "INC-FT003-01")
    assert result.evidence_list
    assert all(e["polarity"] == "supports" for e in result.evidence_list)
    assert all(e["target_hypothesis_id"] is None for e in result.evidence_list)


def test_conflict_needs_a_recovery_line_not_just_an_error(pipeline):
    without_recovery = run(pipeline, {"docker_output": PORT_CONFLICT_LINE})
    assert without_recovery.decision.status == STATUS_DIAGNOSED

    with_recovery = run(
        pipeline,
        {
            "docker_output": PORT_CONFLICT_LINE
            + "api-1  | WARN  retrying on 8081\n"
            + "api-1  | INFO  listening on 8081\n"
        },
    )
    assert with_recovery.decision.status == STATUS_ABSTAINED
    assert with_recovery.decision.reason_code == REASON_CONFLICTING_EVIDENCE


def test_contradiction_alone_never_diagnoses(pipeline):
    engine = RuleEngine(RulesConfig.from_file(RULES_CONFIG_PATH))
    only_negative = [
        {
            "id": "E1",
            "polarity": "contradicts",
            "target_hypothesis_id": "RC_port_conflict",
            "weight": 0.6,
            "data": {},
        }
    ]
    decision = engine.decide(
        analysis_id=ANALYSIS_ID,
        evidence_list=only_negative,
        observations_present=True,
    )
    assert decision.status == STATUS_ABSTAINED
    assert decision.selected is None


def test_unattributed_negative_evidence_is_not_a_conflict(pipeline, corpus):
    # الدليل المعاكس بيتطلب observation مطابقة + قاعدة + إسناد؛ نص فيه
    # "listening on" من غير تعارض منفذ مش بيدخل أصلًا كـobservation.
    result = run(pipeline, {"docker_output": "api-1  | INFO  listening on 8081\n"})
    assert not [e for e in result.evidence_list if e.get("polarity") == "contradicts"]


# ---------------------------------------------------------------------------
# 4) الترتيب مش كفاية، والغموض بيطلع بسبب واضح
# ---------------------------------------------------------------------------


def test_high_score_cannot_bypass_sufficiency():
    engine = RuleEngine(RulesConfig.from_file(RULES_CONFIG_PATH))
    # دليل بأعلى وزن ممكن، بس من غير سياق مُثبت: RC_missing_env بيتطلب
    # سياق مُثبت، فالدرجة العالية ما بتتحولش لتشخيص.
    unproven = [
        {
            "id": "E1",
            "polarity": "supports",
            "failure_type_id": "FT001",
            "classification_rule_id": "CR001",
            "data": {"key": "DB_HOST", "lookup_kind": "env_lookup"},
        }
    ]
    decision = engine.decide(analysis_id=ANALYSIS_ID, evidence_list=unproven, observations_present=True)
    assert decision.status == STATUS_ABSTAINED
    assert decision.reason_code == REASON_INSUFFICIENT_EVIDENCE


def test_two_competing_candidates_abstain_as_ambiguous(pipeline):
    result = run(
        pipeline,
        {"docker_output": MISSING_ENV_DOCKER_OUTPUT + PORT_CONFLICT_LINE},
    )
    assert result.decision.status == STATUS_ABSTAINED
    assert result.decision.reason_code == REASON_AMBIGUOUS_EVIDENCE
    # المرشحين الاتنين موجودين ومرتبين، حتى لو القرار امتناع.
    assert {h.failure_type_id for h in result.hypotheses} == {"FT001", "FT003"}


def test_unsupported_signature_is_not_reported_as_no_matching_evidence():
    engine = RuleEngine(RulesConfig.from_file(RULES_CONFIG_PATH))
    decision = engine.decide(
        analysis_id=ANALYSIS_ID,
        evidence_list=[],
        observations_present=True,
        unmapped_observations=True,
    )
    # نوع خارج التصنيف = مدخل غير مدعوم، مش امتناع: status=unsupported, exit 3.
    assert decision.status == STATUS_UNSUPPORTED
    assert decision.reason_code == REASON_UNSUPPORTED_FAILURE_TYPE
    assert decision.exit_code == 3


# ---------------------------------------------------------------------------
# 5) عزل فشل الاستخلاص
# ---------------------------------------------------------------------------


def test_one_failing_extractor_does_not_kill_the_analysis(pipeline, monkeypatch):
    from extractors.port_conflict_extractor import PortConflictDockerExtractor

    def boom(self, context):
        raise RuntimeError("extractor exploded")

    monkeypatch.setattr(PortConflictDockerExtractor, "extract", boom)
    result = run(pipeline, {"docker_output": MISSING_ENV_DOCKER_OUTPUT + PORT_CONFLICT_LINE})

    assert result.decision.status == STATUS_DIAGNOSED
    assert result.decision.selected.failure_type_id == "FT001"
    failures = result.decision.extraction_failures
    assert len(failures) == 1
    assert failures[0].extractor_id == "port_conflict_docker_extractor"
    assert failures[0].error_type == "RuntimeError"


def test_failed_extraction_is_not_a_successful_empty_result(pipeline, monkeypatch):
    classes = registry.get_extractor_classes_for_source("docker_output")
    assert classes

    def boom(self, context):
        raise RuntimeError("extractor exploded")

    for cls in classes:
        monkeypatch.setattr(cls, "extract", boom)

    result = run(pipeline, {"docker_output": MISSING_ENV_DOCKER_OUTPUT})
    assert result.decision.status == STATUS_ANALYSIS_FAILED
    assert result.decision.reason_code == REASON_ANALYSIS_ERROR
    assert result.decision.exit_code == 1
    assert len(result.decision.extraction_failures) == len(classes)


def test_incomplete_extraction_is_named_when_evidence_is_missing(pipeline, monkeypatch):
    classes = registry.get_extractor_classes_for_source("docker_output")
    for cls in classes:
        monkeypatch.setattr(cls, "extract", lambda self, context: (_ for _ in ()).throw(RuntimeError("boom")))
    # مصدر تاني ناجح لكنه مالوش دليل: الفشل لازم يظهر كـINCOMPLETE_ANALYSIS
    # مش كـ"مفيش دليل".
    result = run(pipeline, {"docker_output": MISSING_ENV_DOCKER_OUTPUT, "traceback": "all good\n"})
    assert result.decision.reason_code in (REASON_ANALYSIS_ERROR, REASON_INCOMPLETE_ANALYSIS)


# ---------------------------------------------------------------------------
# 6) العقد الموحّد: التقرير والـweb
# ---------------------------------------------------------------------------


def test_report_states_the_actual_outcome(pipeline, corpus):
    renderer = IncidentReportRenderer(fix_hints={})
    conflict = run_incident(pipeline, corpus, "INC-DECOY-04")
    text = renderer.render(conflict)
    assert "contradicted" in text.lower()
    assert "CONFLICTING_EVIDENCE" in text

    clean = run_incident(pipeline, corpus, "INC-ABST-01")
    clean_text = renderer.render(clean)
    assert "No evidence matching a supported failure type" in clean_text
    assert "NO_MATCHING_EVIDENCE" in clean_text


@pytest.fixture()
def web_server(tmp_path):
    handler = type(
        "ScopedAutoRCAHandler",
        (web_app.AutoRCAHandler,),
        {
            "settings": web_app.WebSettings(
                host="127.0.0.1", token="t0ken", allowed_roots=(tmp_path,)
            ),
            "limiter": web_app.RateLimiter(),
        },
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join()


def _post(url: str, payload: dict):
    request = urllib.request.Request(
        f"{url}/api/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-AutoRCA-Token": "t0ken"},
        method="POST",
    )
    with urllib.request.urlopen(request) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def _git(repo, *args):
    import subprocess

    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _repo(tmp_path, name: str, mutate):
    repo = tmp_path / name
    repo.mkdir()
    (repo / "app.py").write_text("print('v1')\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    mutate(repo)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "change")
    return {"repo": str(repo), "environment": "production", "full_name": "demo/repo"}


def _added_line_only(repo):
    (repo / "notes.txt").write_text("a new note\n", encoding="utf-8")


def _neutral_removed_line(repo):
    (repo / "app.py").write_text("", encoding="utf-8")


# ---------------------------------------------------------------------------
# 8) عقد الـHTTP: 200 للتحليل المكتمل، 400 للطلب الغلط، 500 للفشل الداخلي
# ---------------------------------------------------------------------------


def test_api_abstained_is_200_and_carries_the_contract(web_server, tmp_path):
    payload = _repo(tmp_path, "abstained", _neutral_removed_line)
    status, body = _post(web_server, payload)
    assert status == 200
    deterministic = body["deterministic"]
    assert deterministic["status"] == STATUS_ABSTAINED
    assert deterministic["reason_code"]
    assert deterministic["root_cause"] is None
    assert deterministic["explanation"]
    assert "candidates" in deterministic and "evidence_summary" in deterministic
    assert "extraction_failures" in deterministic
    assert body["final_rca"] is None


def test_api_abstained_reports_every_extractor_state(web_server, tmp_path):
    """
    Sprint 8: الامتناع بيوصل مع حالة كل extractor — مش بس عدد الأخطاء.
    اللي اشتغل يقول اشتغل، واللي مصدره مش موجود يقول skipped صريح.
    """
    payload = _repo(tmp_path, "abstained", _neutral_removed_line)
    status, body = _post(web_server, payload)
    assert status == 200

    extraction = body["deterministic"]["extraction"]
    assert extraction, "an abstention still says what every extractor did"

    vocabulary = {
        "completed_with_evidence",
        "completed_without_evidence",
        "failed",
        "skipped",
        "cancelled_or_timed_out",
    }
    outcomes = [entry["outcome"] for entry in extraction]
    assert set(outcomes) <= vocabulary
    # sources that were not supplied are reported as skipped, never omitted
    assert "skipped" in outcomes
    for entry in extraction:
        assert entry["extractor_id"] and entry["source"]
    assert body["llm_error_code"] is None


def test_api_unsupported_is_200_not_an_error(web_server, tmp_path):
    # diff فيه سطور مضافة بس: observation موجودة، ومفيش قاعدة تغطيها،
    # فالنوع خارج التصنيف -> status unsupported (exit 3 في الـCLI، و200 هنا).
    payload = _repo(tmp_path, "unsupported", _added_line_only)
    status, body = _post(web_server, payload)
    assert status == 200
    deterministic = body["deterministic"]
    assert deterministic["status"] == STATUS_UNSUPPORTED
    assert deterministic["reason_code"] == REASON_UNSUPPORTED_FAILURE_TYPE
    assert deterministic["root_cause"] is None


def test_api_diagnosed_is_200_with_root_cause(web_server, tmp_path):
    from tests.test_web_app import _real_incident

    payload = _real_incident(tmp_path)
    status, body = _post(web_server, payload)
    assert status == 200
    deterministic = body["deterministic"]
    assert deterministic["status"] == STATUS_DIAGNOSED
    assert deterministic["reason_code"] is None
    assert deterministic["root_cause"] == "missing_environment_variable"
    assert deterministic["candidates"]


def test_api_malformed_request_is_400(web_server):
    request = urllib.request.Request(
        f"{web_server}/api/analyze",
        data=b"{not json",
        headers={"Content-Type": "application/json", "X-AutoRCA-Token": "t0ken"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)
    assert error.value.code == 400


def test_api_missing_incident_data_is_400(web_server):
    with pytest.raises(urllib.error.HTTPError) as error:
        _post(web_server, {"repo": "/tmp"})
    assert error.value.code == 400


def test_api_analysis_failure_is_500(web_server, monkeypatch):
    payload = {
        "deterministic": {"status": STATUS_ANALYSIS_FAILED, "reason_code": REASON_ANALYSIS_ERROR},
        "final_rca": None,
        "llm_error": None,
    }
    monkeypatch.setattr(web_app, "analyze_incident", lambda incoming, settings: payload)
    with pytest.raises(urllib.error.HTTPError) as error:
        _post(web_server, {"repo": "/tmp"})
    assert error.value.code == 500


# ---------------------------------------------------------------------------
# 9) حدود الدليل المعاكس: ضعيف، حاسم، وثبات الترتيب
# ---------------------------------------------------------------------------


def _positive(evidence_id: str, port: int = 8080, rule: str = "CR005") -> dict:
    return {
        "id": evidence_id,
        "polarity": "supports",
        "failure_type_id": "FT003",
        "classification_rule_id": rule,
        "data": {"port": port},
    }


def _negative(evidence_id: str, weight: float, target: str = "RC_port_conflict") -> dict:
    return {
        "id": evidence_id,
        "polarity": "contradicts",
        "target_hypothesis_id": target,
        "classification_rule_id": "CT001",
        "weight": weight,
        "data": {"port": 8080, "recovered": "true"},
    }


def _engine() -> RuleEngine:
    return RuleEngine(RulesConfig.from_file(RULES_CONFIG_PATH))


def test_weak_negative_evidence_cannot_cancel_strong_positive():
    """A: معاكس أضعف من العتبة لا يقلب تشخيصًا صحيحًا."""
    engine = _engine()
    decision = engine.decide(
        analysis_id=ANALYSIS_ID,
        evidence_list=[_positive("E1"), _negative("E2", weight=0.30)],
        observations_present=True,
    )
    assert decision.status == STATUS_DIAGNOSED
    assert decision.selected.failure_type_id == "FT003"
    assert decision.contradicting_ids == ("E2",)
    assert decision.supporting_ids == ("E1",)


def test_decisive_negative_evidence_abstains_on_conflict():
    """B: معاكس عند العتبة (1.0 x score) يوقف التشخيص بـCONFLICTING_EVIDENCE."""
    engine = _engine()
    decision = engine.decide(
        analysis_id=ANALYSIS_ID,
        evidence_list=[_positive("E1"), _negative("E2", weight=0.60)],
        observations_present=True,
    )
    assert decision.status == STATUS_ABSTAINED
    assert decision.reason_code == REASON_CONFLICTING_EVIDENCE
    assert decision.selected is None
    assert decision.contradicting_ids == ("E2",)
    assert decision.supporting_ids == ("E1",)


def test_negative_evidence_is_tied_to_its_own_hypothesis():
    """A/B: المعاكس على فرضية تانية ما بيأثرش على المرشح الأول."""
    engine = _engine()
    decision = engine.decide(
        analysis_id=ANALYSIS_ID,
        evidence_list=[_positive("E1"), _negative("E2", weight=0.90, target="RC_missing_env")],
        observations_present=True,
    )
    assert decision.status == STATUS_DIAGNOSED
    assert decision.selected.failure_type_id == "FT003"


def test_evidence_order_does_not_change_the_decision():
    """C: نفس المحتوى بترتيب مختلف = نفس القرار بالحرف."""
    import itertools

    engine = _engine()
    items = [_positive("E1"), _negative("E2", weight=0.60), _positive("E3", port=9090)]
    signatures = set()
    for permutation in itertools.permutations(items):
        decision = engine.decide(
            analysis_id=ANALYSIS_ID,
            evidence_list=list(permutation),
            observations_present=True,
        )
        signatures.add(
            (
                decision.status,
                decision.reason_code,
                decision.selected.failure_type_id if decision.selected else None,
                tuple(sorted(decision.supporting_ids)),
                tuple(sorted(decision.contradicting_ids)),
            )
        )
    assert len(signatures) == 1


def test_duplicate_evidence_is_not_independent_corroboration():
    """دليل مكرر بنفس القاعدة والبيانات مش تعزيز مستقل."""
    engine = _engine()
    engine._sufficiency_policy = {
        **engine._sufficiency_policy,
        "per_hypothesis": {
            **engine._sufficiency_policy["per_hypothesis"],
            "RC_port_conflict": {"min_supporting_evidence": 2, "requires_proven_context": False},
        },
    }
    duplicated = engine.decide(
        analysis_id=ANALYSIS_ID,
        evidence_list=[_positive("E1"), _positive("E2")],
        observations_present=True,
    )
    assert duplicated.status == STATUS_ABSTAINED
    assert duplicated.reason_code == REASON_INSUFFICIENT_EVIDENCE

    distinct = engine.decide(
        analysis_id=ANALYSIS_ID,
        evidence_list=[_positive("E1", port=8080), _positive("E2", port=9090)],
        observations_present=True,
    )
    assert distinct.status == STATUS_DIAGNOSED
