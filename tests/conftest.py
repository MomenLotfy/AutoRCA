"""Global test isolation: opt-in stores must never leak from the shell."""

import pytest


@pytest.fixture(autouse=True)
def _isolate_opt_in_stores(monkeypatch):
    # AUTORCA_MEMORY_DIR / AUTORCA_METRICS_DIR exported in a developer
    # shell would make web analyses record/match real local stores and
    # break determinism comparisons. Tests that need them set them
    # explicitly with monkeypatch.setenv, which runs after this fixture.
    monkeypatch.delenv("AUTORCA_MEMORY_DIR", raising=False)
    monkeypatch.delenv("AUTORCA_METRICS_DIR", raising=False)
