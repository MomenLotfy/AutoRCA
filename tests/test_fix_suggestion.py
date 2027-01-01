"""Fix suggestions: deterministic, evidence-specific, never auto-applied."""
from types import SimpleNamespace

from integrations.pr_comment import build_comment
from reporting.fix_suggestion import suggest_fix
from reporting.json_report import build_json_report

ALL_FT = [f"FT{number:03d}" for number in range(1, 16)]


def _result(ft="FT001", status="diagnosed", data=None):
    obs = SimpleNamespace(id="O1", kind="key_error", source="ci_log",
                          data=data or {},
                          location=SimpleNamespace(line=1))
    selected = SimpleNamespace(
        id="H1", label="x", failure_type_id=ft, description="d", score=0.55,
        status="selected",
        links=[SimpleNamespace(evidence_id="E1", relation="supports")],
    ) if status == "diagnosed" else None
    return SimpleNamespace(
        decision=SimpleNamespace(status=status, reason_code=None, detail="",
                                 sufficiency_detail="", candidates=[],
                                 contradicting_ids=()),
        selected=selected,
        observations=[obs],
        evidence_list=[{"id": "E1", "source": "ci_log", "type": "t",
                        "classification_rule_id": "CR001",
                        "observation_id": "O1", "raw_reference": "line",
                        "polarity": "supports"}],
        hypotheses=[selected] if selected else [],
        extraction=[],
    )


def test_every_failure_type_has_checkable_steps():
    for ft in ALL_FT:
        suggestion = suggest_fix(_result(ft))
        assert suggestion is not None, ft
        assert suggestion["failure_type_id"] == ft
        assert len(suggestion["steps"]) >= 2
        assert suggestion["approval_required"] is True
        assert "never applies" in suggestion["note"]
        assert "patch_guidance" not in suggestion  # only with the flag


def test_abstain_and_failure_get_no_suggestion():
    assert suggest_fix(_result(status="abstained")) is None
    assert suggest_fix(_result(status="analysis_failed")) is None


def test_evidence_specific_names_and_placeholder_patch():
    suggestion = suggest_fix(
        _result("FT001", data={"key": "DATABASE_URL"}), include_patch=True)
    assert "DATABASE_URL" in suggestion["steps"][0]
    assert "DATABASE_URL=<value-from-your-secret-store>" in \
        suggestion["patch_guidance"]

    suggestion = suggest_fix(
        _result("FT008", data={"name": "key"}), include_patch=True)
    assert "key" in suggestion["steps"][0]
    assert "key" in suggestion["patch_guidance"]

    suggestion = suggest_fix(
        _result("FT004", data={"name": "Mapping", "module": "collections"}),
        include_patch=True)
    assert "Mapping" in suggestion["steps"][0]
    assert "collections" in suggestion["patch_guidance"]


def test_no_secret_values_and_unsafe_names_dropped():
    suggestion = suggest_fix(
        _result("FT001", data={"key": "X; rm -rf /"}), include_patch=True)
    assert "rm -rf" not in " ".join(suggestion["steps"])
    assert "patch_guidance" not in suggestion

    suggestion = suggest_fix(
        _result("FT001", data={"key": "DATABASE_URL",
                               "value": "Sup3rSecret99"}),
        include_patch=True)
    assert "Sup3rSecret99" not in str(suggestion)


def test_json_report_carries_suggestion_additively():
    taxonomy = {"FT001": {"type": "t", "default_severity": "high"}}
    document = build_json_report(_result("FT001", data={"key": "DATABASE_URL"}),
                                 0.55, taxonomy, {"FT001": "hint"})
    assert document["schema_version"] == 1
    assert document["fix_suggestion"]["failure_type_id"] == "FT001"
    assert "patch_guidance" not in document["fix_suggestion"]

    document = build_json_report(_result(status="abstained"), None,
                                 taxonomy, {})
    assert document["fix_suggestion"] is None


def test_pr_comment_lists_steps_and_abstain_has_none():
    report = {
        "status": "diagnosed",
        "root_cause": {"label": "missing_environment_variable",
                       "failure_type_id": "FT001", "severity": "high",
                       "confidence": 0.55, "suggested_fix": "hint"},
        "fix_suggestion": {"steps": ["Set DATABASE_URL in the secret store."],
                           "approval_required": True},
        "evidence": [],
    }
    comment = build_comment(report)
    assert "Fix suggestion (approve before applying)" in comment
    assert "Set DATABASE_URL" in comment

    report = {"status": "abstained", "reason_code": "NO_MATCHING_EVIDENCE",
              "next_steps": ["Collect the log."], "fix_suggestion": None,
              "evidence": []}
    comment = build_comment(report)
    assert "Fix suggestion" not in comment
