"""Pre-deploy drift detection: declared config vs actual runtime state.

Pure and deterministic: this package parses text it is handed and
compares whitelisted fields only. It never touches the filesystem,
the network, or a subprocess; collectors/drift_collect.py owns I/O.
"""
from .engine import (
    DriftInputError,
    build_report,
    parse_env_names,
    parse_snapshot,
    render_text,
    snapshot_from_documents,
)

__all__ = [
    "DriftInputError",
    "build_report",
    "parse_env_names",
    "parse_snapshot",
    "render_text",
    "snapshot_from_documents",
]
