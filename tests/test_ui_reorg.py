"""UI reorganize contract: tabs/scenarios, no feature removal."""

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "web" / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
JS = (STATIC / "app.js").read_text(encoding="utf-8")
CSS = (STATIC / "styles.css").read_text(encoding="utf-8")


def test_four_scenario_tabs():
    for tab in ("auto", "github", "manual", "report"):
        assert f'id="tab-{tab}"' in HTML
        assert f'id="panel-{tab}"' in HTML
        assert f'aria-controls="panel-{tab}"' in HTML
    for label in ("Auto", "GitHub", "Manual evidence", "Report &amp; history"):
        assert label in HTML
    assert 'role="tablist"' in HTML
    assert HTML.count('role="tabpanel"') == 4


def test_tab_switching_is_vanilla_and_accessible():
    assert 'querySelectorAll(".tab[data-tab]")' in JS
    assert "aria-selected" in JS
    assert "ArrowRight" in JS and "ArrowLeft" in JS
    assert ".tab-panel[hidden]" in CSS
    assert '.tab[aria-selected="true"]' in CSS


def test_no_feature_removed():
    for element_id in (
        "auto-analyze", "auto-status", "auto-sources", "github-list",
        "github-diagnose", "github-status", "github-runs", "submit-button",
        "report", "report-refresh", "report-summary", "history",
        "history-refresh", "history-list", "abstention-block",
        "fix-suggestion-block", "incident-memory-block", "evidence-list",
    ):
        assert f'id="{element_id}"' in HTML
    for field in (
        "auto_target", "github_repo", "github_run", "repo", "environment",
        "commit", "full_name", "token", "no_diff",
    ):
        assert f'name="{field}"' in HTML
    for endpoint in ("/api/analyze", "/api/auto-analyze", "/api/github/runs",
                     "/api/github/diagnose", "/api/report", "/api/history"):
        assert endpoint in JS


def test_decision_panel_stays_right_and_token_visible():
    assert HTML.index('id="panel-auto"') < HTML.index('id="results"')
    assert HTML.index('name="token"') < HTML.index('role="tablist"')
    assert "Seen before (incident memory)" in HTML
    assert "Why no root cause was named" in HTML
    assert "Fix suggestion (approve before applying)" in HTML


def test_no_external_assets_and_responsive():
    for blob in (HTML, JS, CSS):
        assert "https://" not in blob
        assert "//cdn" not in blob
    assert "@media(max-width:920px)" in CSS
    assert "@media(max-width:520px)" in CSS
    assert "prefers-reduced-motion" in CSS
    assert not re.search(r"confidence[^<]{0,40}%", HTML)
