"""PR comment: one marked comment, honest abstain, no-op outside PRs."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations"))

from pr_comment import MARKER, build_comment, maybe_comment, pr_number_from_env

DIAGNOSED = {
    "status": "diagnosed", "reason_code": None,
    "root_cause": {"label": "missing_environment_variable", "failure_type_id": "FT001",
                   "severity": "high", "confidence": 0.55,
                   "suggested_fix": "Set DATABASE_URL in the environment."},
    "evidence": [{"source": "ci_log", "line": 42, "summary": "KeyError: 'DATABASE_URL'"}],
    "next_steps": [],
}
ABSTAINED = {
    "status": "abstained", "reason_code": "NO_MATCHING_EVIDENCE", "root_cause": None,
    "evidence": [], "next_steps": ["Attach the failing job log."],
}
ENV = {"AUTORCA_COMMENT_ON_PR": "true", "GITHUB_REF": "refs/pull/7/merge",
       "GITHUB_REPOSITORY": "owner/repo"}


class FakeGh:
    def __init__(self, existing=""):
        self.calls = []
        self.existing = existing

    def __call__(self, *args, stdin=None):
        self.calls.append((args, stdin))
        class R:  # noqa: D401 - tiny stub
            returncode = 0
            stdout = ""
            stderr = ""
        result = R()
        if "--jq" in args:
            result.stdout = self.existing
        return result


def test_comment_has_marker_cause_evidence_and_rule_weight():
    body = build_comment(DIAGNOSED)
    assert MARKER in body
    assert "missing_environment_variable" in body and "FT001" in body
    assert "0.55" in body and "rule weight" in body and "%" not in body
    assert "ci_log:42" in body


def test_abstain_comment_is_honest():
    body = build_comment(ABSTAINED)
    assert "abstained" in body and "NO_MATCHING_EVIDENCE" in body
    assert "Attach the failing job log." in body
    assert "Root cause" not in body


def test_creates_then_updates_single_comment():
    gh = FakeGh(existing="")
    assert maybe_comment(DIAGNOSED, ENV, gh=gh) == "created"
    assert "POST" in gh.calls[-1][0]
    assert json.loads(gh.calls[-1][1])["body"].startswith(MARKER)
    gh = FakeGh(existing="123")
    assert maybe_comment(DIAGNOSED, ENV, gh=gh) == "updated"
    assert "PATCH" in gh.calls[-1][0]
    assert any("issues/comments/123" in a for a in gh.calls[-1][0])


def test_no_pr_context_and_disabled_are_noops():
    gh = FakeGh()
    assert maybe_comment(DIAGNOSED, {**ENV, "GITHUB_REF": "refs/heads/main"}, gh=gh) == "no-pr-context"
    assert maybe_comment(DIAGNOSED, {**ENV, "AUTORCA_COMMENT_ON_PR": "false"}, gh=gh) == "disabled"
    assert gh.calls == []


def test_pr_number_parsing():
    assert pr_number_from_env({"GITHUB_REF": "refs/pull/42/merge"}) == 42
    assert pr_number_from_env({"GITHUB_REF": "refs/heads/main"}) is None
    assert pr_number_from_env({}) is None
