"""Wave 7d: cross-service bundle correlation (ADR 0018).

Positives/negatives from recorded kind bundles under
evaluation/bundles/; synthetic negatives remove one proof each:
ordering, window, ambiguity, unnamed host, healthy upstream,
missing timestamps, symptom upstream. Single-incident diagnosis
must be unchanged by bundle analysis.
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from evidence.bundle import BundleError, correlate_bundle, parse_bundle
from pipeline import AnalysisPipeline, PipelineInput

ROOT = Path(__file__).resolve().parents[1]
BUNDLES = ROOT / "evaluation" / "bundles"


def pipeline():
    return AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")


def run_bundle(bundle):
    pipe = pipeline()
    results = {name: pipe.run(PipelineInput(
        analysis_id=f"AR-20260101-{name}", sources=svc.sources))
        for name, svc in bundle.services.items()}
    return correlate_bundle(bundle, results), results


def recorded(name):
    return parse_bundle((BUNDLES / name / "bundle.json").read_text())


def test_recorded_positive_explained_by():
    report, _ = run_bundle(recorded("wave7d-positive"))
    assert report["correlations"][0]["verdict"] == "explained_by"
    assert report["root_cause"]["service"] == "upstream"


def test_recorded_coincidence_abstains():
    report, _ = run_bundle(recorded("wave7d-coincidence"))
    assert report["correlations"][0]["verdict"] == "abstained"
    assert report["root_cause"] is None


def fake_result(label, status="diagnosed"):
    selected = SimpleNamespace(label=label, failure_type_id="FT009") if label else None
    return SimpleNamespace(status=status, selected=selected)


def synthetic(up_at="2026-01-01T00:00:00Z", caller_at="2026-01-01T00:01:00Z",
              host_text="connect upstream:8080 refused", deps=None):
    return parse_bundle(json.dumps({
        "schema_version": 1, "bundle_id": "synthetic",
        "services": [
            {"name": "upstream", "failure_at": up_at,
             "sources": {"docker_output": "upstream crashed"}},
            {"name": "caller", "failure_at": caller_at,
             "sources": {"docker_output": host_text}}],
        "dependencies": deps or [{"from": "caller", "to": "upstream",
                                   "host": "upstream"}]}))


def verdict(bundle, up_label="missing_environment_variable",
            caller_label="dependency_unreachable"):
    results = {"upstream": fake_result(up_label),
               "caller": fake_result(caller_label)}
    return correlate_bundle(bundle, results)["correlations"][0]["verdict"]


def test_synthetic_positive():
    assert verdict(synthetic()) == "explained_by"


def test_reversed_ordering_abstains():
    bundle = synthetic(up_at="2026-01-01T00:02:00Z",
                       caller_at="2026-01-01T00:01:00Z")
    assert verdict(bundle) == "abstained"


def test_window_exceeded_abstains():
    bundle = synthetic(caller_at="2026-01-01T01:00:00Z")
    assert verdict(bundle) == "abstained"


def test_unnamed_host_abstains():
    assert verdict(synthetic(host_text="connect db:5432 refused")) == "abstained"


def test_healthy_upstream_abstains():
    assert verdict(synthetic(), up_label=None) == "abstained"


def test_symptom_upstream_abstains():
    assert verdict(synthetic(), up_label="dependency_unreachable") == "abstained"


def test_missing_timestamps_abstain():
    assert verdict(synthetic(up_at=None)) == "abstained"


def test_multiple_candidates_abstain():
    deps = [{"from": "caller", "to": "upstream", "host": "upstream"},
            {"from": "caller", "to": "upstream", "host": "upstream"}]
    assert verdict(synthetic(deps=deps)) == "abstained"


def test_malformed_bundles_refused():
    for text in ("not json", "{}", json.dumps({"schema_version": 1,
                 "services": [], "dependencies": []})):
        with pytest.raises(BundleError):
            parse_bundle(text)


def test_single_incident_unchanged():
    bundle = recorded("wave7d-positive")
    _, results = run_bundle(bundle)
    pipe = pipeline()
    alone = pipe.run(PipelineInput(
        analysis_id="AR-20260101-alone",
        sources=bundle.services["caller"].sources))
    assert alone.status == results["caller"].status
    assert (alone.selected.label if alone.selected else None) == \
        (results["caller"].selected.label if results["caller"].selected else None)
