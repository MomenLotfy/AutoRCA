"""Approved prototype applied exactly: layout, details, real wiring."""
from pathlib import Path
STATIC = Path(__file__).resolve().parents[1] / "web" / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
JS = (STATIC / "app.js").read_text(encoding="utf-8")
CSS = (STATIC / "styles.css").read_text(encoding="utf-8")

def test_prototype_header_and_tabs():
    for text in ("logo-mark", "What failed?", "⚡ Auto", "One click.",
                  "Fastest way for a pipeline failure.", "Full control.",
                  "Your diagnosis history at a glance"):
        assert text in HTML
    assert HTML.index('name="token"') < HTML.index('role="tablist"')

def test_prototype_decision_details():
    for element_id in ("cause-sub", "failure-type", "header-analysis-id",
                       "confidence-value", "confidence-meter", "root-cause",
                       "severity", "commit-sha", "repository",
                       "abstention-block", "incident-memory-block",
                       "fix-suggestion-block", "evidence-list"):
        assert f'id="{element_id}"' in HTML
    assert "rule weight" in HTML and "(not a probability)" in HTML
    assert "Seen before (incident memory)" in HTML
    assert "Fix suggestion (approve before applying)" in HTML

def test_real_data_wiring_no_sample():
    assert "sample" not in HTML.lower()
    for endpoint in ("/api/analyze", "/api/auto-analyze", "/api/github/runs",
                     "/api/github/diagnose", "/api/report", "/api/history"):
        assert endpoint in JS
    for fn in ("renderSourceCards", "sourceCard", "COLLECTED", "UNAVAILABLE",
               "kpis", "bar-row", "history-row", "Diagnose →"):
        assert fn in JS
    assert "textContent" in JS and "innerHTML" not in JS

def test_prototype_css_and_responsive():
    for cls in (".logo-mark", ".pill", ".scenario", ".source .ic", ".badge",
                ".cause", ".meta-grid", ".ev code", ".fix", ".seen",
                ".abstain", ".kpis", ".bar-row", ".run"):
        assert cls in CSS
    assert "--bg:#0b1220" in CSS and "--accent:#2dd4bf" in CSS
    assert "@media (max-width:1020px)" in CSS
    assert "@media (max-width:560px)" in CSS
    assert "prefers-reduced-motion" in CSS
    for blob in (HTML, JS, CSS):
        assert "https://" not in blob and "//cdn" not in blob
