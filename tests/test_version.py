"""Wave 6a: the distribution version has exactly one source.

version.py holds __version__; the CLI, the web Server header,
pyproject.toml (setuptools dynamic version) and the CHANGELOG
heading must all agree with it. Drift fails here, not in a release.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from version import __version__

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_version_is_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_cli_version_derives_from_single_source(capsys):
    from cli.main import VERSION, build_arg_parser

    assert VERSION == __version__
    with pytest.raises(SystemExit) as excinfo:
        build_arg_parser().parse_args(["--version"])
    assert excinfo.value.code == 0
    assert capsys.readouterr().out.strip() == f"autorca {__version__}"


def test_web_server_header_derives_from_single_source():
    from web_app import AutoRCAHandler

    assert AutoRCAHandler.server_version == f"AutoRCAWeb/{__version__}"


def test_pyproject_reads_version_dynamically():
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'dynamic = ["version"]' in text
    assert 'version = {attr = "version.__version__"}' in text
    assert not re.search(r'(?m)^version = "\d', text)


def test_no_hardcoded_version_copies_in_entry_points():
    for relative in ("cli/main.py", "web_app.py"):
        text = (REPO_ROOT / relative).read_text(encoding="utf-8")
        assert __version__ not in text, relative
        assert "0.1.0" not in text, relative


def test_changelog_has_current_version_section():
    text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert re.search(
        rf"(?m)^## \[{re.escape(__version__)}\] - \d{{4}}-\d{{2}}-\d{{2}}$",
        text,
    )


def test_wrapper_forwards_version(capsys):
    import autorca

    with pytest.raises(SystemExit) as excinfo:
        autorca.run(["--version"])
    assert excinfo.value.code == 0
    assert capsys.readouterr().out.strip() == f"autorca {__version__}"
