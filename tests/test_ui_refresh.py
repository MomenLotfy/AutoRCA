"""UI refresh: seen-before + diagnosis report panel, README features."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "web/static/index.html").read_text(encoding="utf-8")
JS = (ROOT / "web/static/app.js").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
WEB = (ROOT / "web_app.py").read_text(encoding="utf-8")


def test_seen_before_block_present_and_textcontent_only():
    for element_id in ("incident-memory-block",
                       "incident-memory-summary",
                       "incident-memory-resolution"):
        assert f'id="{element_id}"' in HTML
    assert "Seen before (incident memory)" in HTML
    assert "decision.incident_memory" in JS
    assert "innerHTML" not in JS


def test_report_panel_present():
    for element_id in ("report", "report-refresh",
                       "report-status", "report-summary"):
        assert f'id="{element_id}"' in HTML
    assert "Diagnosis report" in HTML
    assert 'fetch("/api/report"' in JS
    assert "estimate" in HTML.lower()


def test_no_external_assets_still():
    for blob in (HTML, JS):
        assert "http://" not in blob.replace(
            "http://www.w3.org/2000/svg", "")
        assert "https://" not in blob


def test_web_api_surface_token_gated():
    assert 'path == "/api/report"' in WEB
    assert "_handle_report" in WEB
    assert '"incident_memory": _incident_memory(' in WEB


def test_readme_covers_current_features_honestly():
    for phrase in ("comment-on-pr", "AUTORCA_METRICS_DIR",
                   "AUTORCA_MEMORY_DIR", "autorca report",
                   "autorca remember", "--suggest-fix",
                   "recurring failure types", "seen before",
                   "never applies a fix"):
        assert phrase in README, phrase
    # No invented claims.
    assert "guaranteed" not in README.lower()
    assert not re.search(r"\d+%\s+(accuracy|faster|savings)", README)
