"""Wave 7c: FT005 docker_build_failure, narrowly.

Positives are the real recordings (INC-FT005-02 copy-missing,
INC-FT005-03 step-fail) plus the flipped hand-shaped fixture.
Negatives remove one proof each: pip no-matching-distribution
(recorded INC-FT005-04, FT002 evidence FT005 must not swallow),
successful build (INC-FT005-05), permission-denied marker, DNS
marker, truncated log without tail, two failed-to-solve lines,
tail not at end, generic error without buildkit shape.
Claims only the build failed at that step/path, never why.
"""
from pathlib import Path

from pipeline import AnalysisPipeline, PipelineInput

CASES = Path(__file__).resolve().parents[1] / "evaluation" / "corpus" / "incidents"
ROOT = CASES.parents[2]

STEP_FAIL = (
    "#7 [3/3] RUN make release\n"
    "#7 1.204 compiling\n"
    "------\n"
    'failed to solve: process "/bin/sh -c make release" did not '
    "complete successfully: exit code: 2\n"
)
CONTEXT_FAIL = (
    "#5 [2/3] COPY app.py /app/\n"
    'failed to solve: failed to compute cache key: failed to '
    'calculate checksum of ref abc::xyz: "/app.py": not found\n'
)


def read(incident, name):
    return (CASES / incident / name).read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(
        analysis_id="AR-20260101-000000", sources=sources))


def test_recorded_copy_missing_diagnoses():
    result = run(docker_output=read("INC-FT005-02", "docker_output.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "docker_build_failure"


def test_recorded_step_fail_diagnoses():
    result = run(docker_output=read("INC-FT005-03", "docker_output.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "docker_build_failure"


def test_flipped_fixture_diagnoses():
    result = run(docker_output=read("INC-FT005-01", "docker_output.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "docker_build_failure"


def test_step_fail_shape_diagnoses():
    assert run(docker_output=STEP_FAIL).status == "diagnosed"


def test_context_shape_diagnoses():
    assert run(docker_output=CONTEXT_FAIL).status == "diagnosed"


def test_ci_log_shape_diagnoses():
    log = ("2026-03-18T07:41:02.113Z  #7 [3/3] RUN make release\n"
           '2026-03-18T07:41:02.410Z  failed to solve: process '
           '"/bin/sh -c make release" did not complete successfully: '
           "exit code: 2\n"
           "2026-03-18T07:41:02.500Z  ##[error]Process completed "
           "with exit code 1.\n")
    assert run(ci_log=log).status == "diagnosed"


def test_recorded_pip_missing_abstains():
    assert run(docker_output=read(
        "INC-FT005-04", "docker_output.txt")).status == "abstained"


def test_recorded_success_abstains():
    assert run(docker_output=read(
        "INC-FT005-05", "docker_output.txt")).status == "abstained"


def test_permission_marker_abstains():
    log = "#7 RUN cp x /root/\ncp: Permission denied\n" + STEP_FAIL.split("\n", 2)[2]
    assert run(docker_output=log).status == "abstained"


def test_dns_marker_abstains():
    log = "curl: Could not resolve host: example.invalid\n" + STEP_FAIL
    assert run(docker_output=log).status == "abstained"


def test_truncated_without_tail_abstains():
    assert run(docker_output="#7 RUN make\ncompiling\n").status == "abstained"


def test_two_tails_abstain():
    assert run(docker_output=STEP_FAIL + STEP_FAIL).status == "abstained"


def test_tail_not_at_end_abstains():
    assert run(docker_output=STEP_FAIL + "retrying build\n").status == "abstained"


def test_generic_error_abstains():
    assert run(docker_output="ERROR: build failed\n").status == "abstained"
