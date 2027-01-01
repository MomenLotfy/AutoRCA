"""UI contract: professional look, unchanged system design.

The redesign is presentation only. These tests pin the contract the
server and the owner rely on: same element ids, same field names,
same endpoints, no external assets (the CSP forbids them anyway),
and confidence shown as a rule weight, never a percent.
"""

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "web" / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
JS = (STATIC / "app.js").read_text(encoding="utf-8")
CSS = (STATIC / "styles.css").read_text(encoding="utf-8")

EXPECTED_IDS = {
    "analysis-form", "submit-button", "status", "empty-state", "results",
    "incident-id", "environment-badge", "confidence-value",
    "confidence-meter", "root-cause", "severity", "commit-sha",
    "repository", "evidence-list", "ai-heading", "ai-content",
    "explanation", "reasoning", "fix-description", "fix-steps",
    "ai-unavailable", "llm-error", "history", "history-refresh",
    "history-status", "history-list", "history-detail",
    "footer-analysis-id",
}

SOURCES = (
    "traceback", "ci_log", "test_output", "docker_log", "k8s_pod",
    "k8s_events", "docker_events", "kernel_log",
)


def test_all_element_ids_preserved():
    found = set(re.findall(r'id="([^"]+)"', HTML))
    assert EXPECTED_IDS <= found


def test_all_source_fields_have_path_and_upload():
    for source in SOURCES:
        assert f'name="{source}"' in HTML
        assert f'name="{source}_file" type="file"' in HTML
    for field in ("repo", "environment", "commit", "full_name", "token", "no_diff"):
        assert f'name="{field}"' in HTML


def test_sections_present():
    for text in (
        "What failed?",
        "Before you run it",
        "Root cause decision",
        "What happened, and what to do",
        "Investigation history",
        "Run analysis",
        "Refresh history",
    ):
        assert text in HTML


def test_confidence_is_rule_weight_not_percent():
    assert "rule weight, not a probability" in HTML
    assert "Math.round(confidence * 100)" not in JS
    assert "confidence.toFixed(2)" in JS


def test_no_external_assets():
    for blob in (HTML, JS, CSS):
        # The inline SVG chevron carries an xmlns namespace identifier;
        # it is not a fetched URL.
        blob = blob.replace("http://www.w3.org/2000/svg", "")
        assert "http://" not in blob
        assert "https://" not in blob
        assert "//cdn" not in blob
    assert "@import" not in CSS
    assert 'src="/app.js"' in HTML
    assert 'href="/styles.css"' in HTML


def test_endpoints_unchanged():
    assert 'fetch("/api/analyze"' in JS
    assert 'fetch("/api/history"' in JS
    assert "X-AutoRCA-Token" in JS


def test_animations_respect_reduced_motion():
    assert "@keyframes" in CSS
    assert "prefers-reduced-motion" in CSS
    assert "transition: width" in CSS  # animated confidence meter


def test_two_column_preview_layout():
    assert 'class="layout"' in HTML
    assert "New analysis" in HTML
    assert "engine decides" in HTML
    assert "grid-template-columns:minmax(0,5fr) minmax(0,7fr)" in CSS
    assert "meta-grid" in HTML
    assert 'id="skeleton"' in HTML
    assert "sample" not in HTML.lower()
