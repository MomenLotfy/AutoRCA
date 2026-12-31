"""Wave 6d: documentation must not drift from the code.

Every AUTORCA_* variable and CLI flag named in docs/RUNBOOK.md and
README.md must exist in the code, the documented version must match
version.py, and stale claims (image published, runners tested,
AUTORCA_LLM_PROVIDER) must not reappear. Text-only: runs in the
normal suite without Docker or a server.
"""
from __future__ import annotations

import re
from pathlib import Path

from version import __version__

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = (REPO_ROOT / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
NEW_DOCS = "\n".join(
    (REPO_ROOT / "docs" / name).read_text(encoding="utf-8")
    for name in ("README.md", "USER_GUIDE.md", "OPTIONS_REFERENCE.md",
                 "SCENARIOS.md", "ARCHITECTURE.md",
                 "EVIDENCE_AND_ABSTENTION.md", "EVALUATION.md", "FAQ.md"))


def _code_text() -> str:
    parts = []
    for path in REPO_ROOT.rglob("*.py"):
        rel = path.relative_to(REPO_ROOT)
        if rel.parts[0] in ("tests", "lab", "evaluation", ".venv"):
            continue
        parts.append(path.read_text(encoding="utf-8", errors="ignore"))
    return "\n".join(parts)


CODE = _code_text()


def test_documented_env_vars_exist_in_code():
    documented = set(re.findall(r"AUTORCA_[A-Z_]+", RUNBOOK + README))
    documented -= {"AUTORCA_CI_LOG", "AUTORCA_DIFF", "AUTORCA_REPORT"}
    missing = sorted(name for name in documented if name not in CODE)
    assert not missing, f"documented but not in code: {missing}"


def test_documented_cli_flags_exist_in_code():
    flags = set(re.findall(r"--[a-z][a-z-]+", RUNBOOK))
    flags -= {"--entrypoint", "--network", "--rm", "--tags", "--format"}
    missing = sorted(flag for flag in flags if flag not in CODE)
    assert not missing, f"documented but not in code: {missing}"


def test_runbook_version_matches_single_source():
    assert __version__ in RUNBOOK
    assert __version__ in README


def test_no_stale_or_unearned_claims():
    assert "AUTORCA_LLM_PROVIDER" not in README
    assert "AUTORCA_LLM_PROVIDER" not in RUNBOOK
    assert "not published" not in RUNBOOK
    assert "لم تُنشر بعد" not in README
    assert "published to GHCR on each release tag" in RUNBOOK
    assert "published to GHCR on each release tag" in README
    assert "not tested on a\nreal runner" in README or "not tested on a real runner" in README


def test_runbook_covers_operations_and_exit_codes():
    for needle in (
        "AUTORCA_ALLOWED_ROOTS",
        "AUTORCA_WEB_TOKEN_FILE",
        "AUTORCA_HISTORY_DIR",
        "history.jsonl",
        "stored:false",
        "analysis_failed",
        "64 usage",
        "sha256:<digest>",
        "docs/RELEASING.md",
        "CHANGELOG.md",
    ):
        assert needle in RUNBOOK, needle
    for code in ("401", "403", "421", "429", "413"):
        assert code in RUNBOOK, code


def test_readme_links_runbook_changelog_releasing():
    for needle in ("docs/RUNBOOK.md", "CHANGELOG.md", "docs/RELEASING.md"):
        assert needle in README, needle
        assert (REPO_ROOT / needle).exists(), needle


def test_new_docs_env_vars_and_flags_exist_in_code():
    documented = set(re.findall(r"AUTORCA_[A-Z_]+", NEW_DOCS))
    documented -= {"AUTORCA_CI_LOG", "AUTORCA_DIFF", "AUTORCA_REPORT"}
    # action-internal vars live in action.yml, not .py code
    action = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    missing = sorted(n for n in documented if n not in CODE and n not in action)
    assert not missing, f"documented but not in code: {missing}"
    flags = set(re.findall(r"--[a-z][a-z-]+", NEW_DOCS))
    flags -= {"--entrypoint", "--network", "--rm", "--tags", "--format"}
    missing_flags = sorted(f for f in flags if f not in CODE)
    assert not missing_flags, f"documented flags not in code: {missing_flags}"


def test_new_docs_links_exist():
    for target in re.findall(r"\]\(([A-Z_]+\.md)\)", NEW_DOCS):
        assert (REPO_ROOT / "docs" / target).exists(), target
