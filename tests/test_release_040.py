"""Release 0.4.0 contract: version, changelog heading, branding."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BUMPED = (
    "version.py", "README.md", "docs/FAQ.md",
    "docs/OPTIONS_REFERENCE.md", "docs/README.md", "docs/RUNBOOK.md",
    "docs/USER_GUIDE.md", "examples/pr-diagnosis-workflow.yml",
    "tests/test_image_contract.py", "web/static/index.html",
    ".github/workflows/ci.yml",
)


def test_version_is_040():
    from version import __version__

    assert __version__ == "0.4.0"


def test_changelog_040_section_dated():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.4.0] - 2027-01-01" in text
    assert "## [Unreleased]" in text
    # Old release section stays as history.
    assert "## [0.3.0] - 2026-12-31" in text


def test_no_stale_030_in_bumped_files():
    for rel in BUMPED:
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "0.3.0" not in text, rel
        assert "0.4.0" in text, rel


def test_action_has_marketplace_branding():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert re.search(r"(?m)^branding:\n  icon: search\n  color: blue$", text)
    assert text.startswith("name: AutoRCA\n")
