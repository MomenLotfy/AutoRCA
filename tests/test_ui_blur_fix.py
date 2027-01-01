"""Regression: hidden panels/skeleton must not render as blurred loading."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CSS = (ROOT / "web/static/styles.css").read_text(encoding="utf-8")
JS = (ROOT / "web/static/app.js").read_text(encoding="utf-8")
HTML = (ROOT / "web/static/index.html").read_text(encoding="utf-8")


def test_hidden_attribute_always_wins_over_display_rules():
    # .skeleton{display:grid} and #results{display:grid} previously
    # overrode the UA [hidden] rule -> permanent shimmer bars.
    assert "[hidden]{display:none!important}" in CSS


def test_skeleton_starts_hidden():
    assert 'id="skeleton" class="skeleton" hidden' in HTML


def test_tab_switching_toggles_active_class():
    # Prototype CSS: .panel{display:none} .panel.active{display:block}.
    # Toggling only `hidden` left GitHub/Manual/Report invisible.
    assert 'classList.toggle("active", active)' in JS
    assert "panels[index].hidden = !active" in JS


def test_all_tab_panels_exist():
    for panel in ("panel-auto", "panel-github", "panel-manual", "panel-report"):
        assert f'id="{panel}"' in HTML
