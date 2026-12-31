"""Wave 7b: test_output extractor + FT006 test_failure.

Positives are the real recordings in the corpus (INC-FT006-02) plus
the flipped hand-shaped CI fixture (INC-FT006-01). Each negative
removes one proof: passing run with an expected KeyError (recorded
INC-FT006-03 and the original DECOY-02 docker_output shape),
collection error, setup error, mixed failure+error, truncated output
with FAILED lines but no summary, summary with no FAILED line,
inconsistent FAILED count, duplicate nodeid, xpass-only, two
summaries, and a summary that is not at the tail. The diagnosis
claims only "tests failed", never why.
"""
from pathlib import Path

import web_app
from cli.main import build_arg_parser
from pipeline import AnalysisPipeline, PipelineInput

CASES = Path(__file__).resolve().parents[1] / "evaluation" / "corpus" / "incidents"
ROOT = CASES.parents[2]

FAILING = (
    "============================= test session starts ==============================\n"
    "collected 7 items\n"
    "tests/test_api.py ..F....                                                [100%]\n"
    "=================================== FAILURES ===================================\n"
    "______________________________ test_create_user _______________________________\n"
    "    assert 500 == 201\n"
    "E   assert 500 == 201\n"
    "=========================== short test summary info ============================\n"
    "FAILED tests/test_api.py::test_create_user - assert 500 == 201\n"
    "========================= 1 failed, 6 passed in 0.82s =========================\n"
)


def read(incident, name):
    return (CASES / incident / name).read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-20260101-000000", sources=sources))


# --- positives -------------------------------------------------------------

def test_recorded_failing_pytest_diagnoses():
    result = run(test_output=read("INC-FT006-02", "test_output.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "test_failure"


def test_flipped_fixture_pytest_diagnoses():
    result = run(test_output=read("INC-FT006-01", "test_output.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "test_failure"


def test_failing_pytest_shape_diagnoses():
    result = run(test_output=FAILING)
    assert result.status == "diagnosed"
    assert result.selected.label == "test_failure"


def test_failing_pytest_in_ci_log_does_not_steal_cause():
    log = (
        "2026-03-18T07:41:02.113Z  FAILED tests/test_api.py::test_create_user - assert 500 == 201\n"
        "2026-03-18T07:41:02.410Z  ==================== 1 failed, 6 passed in 0.82s ====================\n"
        "2026-03-18T07:41:02.500Z  ##[error]Process completed with exit code 1.\n"
    )
    assert run(ci_log=log).status == "abstained"


# --- negatives: recorded ---------------------------------------------------

def test_recorded_passing_expected_keyerror_abstains():
    assert run(test_output=read("INC-FT006-03", "test_output.txt")).status == "abstained"


def test_recorded_collection_error_abstains():
    assert run(test_output=read("INC-FT006-04", "test_output.txt")).status == "abstained"


def test_recorded_setup_error_abstains():
    assert run(test_output=read("INC-FT006-05", "test_output.txt")).status == "abstained"


def test_decoy02_passing_run_expected_keyerror_abstains():
    assert run(docker_output=read("INC-DECOY-02", "docker_output.txt")).status == "abstained"


# --- negatives: synthetic, one proof removed each --------------------------

def test_passing_summary_abstains():
    log = FAILING.replace("1 failed, 6 passed", "7 passed")
    log = log.replace("FAILED tests/test_api.py::test_create_user - assert 500 == 201\n", "")
    assert run(test_output=log).status == "abstained"


def test_truncated_failed_without_summary_abstains():
    log = FAILING.rsplit("========================= 1 failed", 1)[0]
    assert run(test_output=log).status == "abstained"


def test_summary_without_failed_line_abstains():
    log = FAILING.replace(
        "FAILED tests/test_api.py::test_create_user - assert 500 == 201\n", "")
    assert run(test_output=log).status == "abstained"


def test_inconsistent_failed_count_abstains():
    log = FAILING.replace("1 failed, 6 passed", "2 failed, 5 passed")
    assert run(test_output=log).status == "abstained"


def test_duplicate_failed_nodeid_abstains():
    log = FAILING.replace("1 failed, 6 passed", "2 failed, 5 passed")
    log = log.replace(
        "FAILED tests/test_api.py::test_create_user - assert 500 == 201\n",
        "FAILED tests/test_api.py::test_create_user - assert 500 == 201\n"
        "FAILED tests/test_api.py::test_create_user - assert 500 == 201\n")
    assert run(test_output=log).status == "abstained"


def test_mixed_failure_and_error_abstains():
    log = FAILING.replace("1 failed, 6 passed", "1 failed, 5 passed, 1 error")
    assert run(test_output=log).status == "abstained"


def test_xpass_only_abstains():
    log = (
        "collected 2 items\n"
        "=========================== short test summary info ============================\n"
        "XPASS tests/test_api.py::test_create_user\n"
        "========================= 1 passed, 1 xpassed in 0.40s =========================\n"
    )
    assert run(test_output=log).status == "abstained"


def test_two_summaries_abstain():
    assert run(test_output=FAILING + FAILING).status == "abstained"


def test_summary_not_at_tail_abstains():
    log = FAILING + "deploy step starting\n"
    assert run(test_output=log).status == "abstained"


def test_collection_error_shape_abstains():
    log = (
        "============================= test session starts ==============================\n"
        "collected 0 items / 1 error\n"
        "==================================== ERRORS ====================================\n"
        "___________________ ERROR collecting tests/test_api.py ____________________\n"
        "ModuleNotFoundError: No module named 'missing_xyz'\n"
        "!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!\n"
        "=============================== 1 error in 0.12s ===============================\n"
    )
    assert run(test_output=log).status == "abstained"


# --- CLI / web parity --------------------------------------------------------

def test_cli_accepts_test_output_flag():
    args = build_arg_parser().parse_args(
        ["analyze", "--repo", "/tmp", "--environment", "local",
         "--no-diff", "--test-output", "/tmp/pytest.txt"])
    assert args.test_output == "/tmp/pytest.txt"


def test_web_source_fields_include_test_output_path_and_upload():
    assert ("test_output", "test_output") in web_app.SOURCE_FIELDS
    assert web_app.UPLOAD_FIELDS["test_output_file"] == "test_output"
