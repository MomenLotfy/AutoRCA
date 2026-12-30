"""Wave 7a: FT004 import_error + FT008 missing required input/secret.

Positives are the real recordings in the corpus. Each negative removes
one proof: handled import with fallback, optional dependency, circular
import, unknown location, two cannot-import lines, container log
without a crashed pod, echoed not-supplied phrase in a passing step,
present-but-empty secret, and runtime env (stays FT001 territory).
FT008 wording never claims secret-vs-input: the label is
missing_required_input_or_secret.
"""
import json
from pathlib import Path

import pytest

from pipeline import AnalysisPipeline, PipelineInput

CASES = Path(__file__).resolve().parents[1] / "evaluation" / "corpus" / "incidents"
ROOT = CASES.parents[2]

TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/app/app/main.py", line 3, in <module>\n'
    "    from collections import Mapping\n"
    "ImportError: cannot import name 'Mapping' from 'collections' "
    "(/usr/local/lib/python3.12/collections/__init__.py)\n"
)
NOT_SUPPLIED = (
    "Run ./.github/actions/record-required\n"
    "Error: Input required and not supplied: api-key\n"
    "Error: Process completed with exit code 1.\n"
)


def read(incident, name):
    return (CASES / incident / name).read_text()


def run(**sources):
    pipeline = AnalysisPipeline.from_config_files(
        ROOT / "rules" / "rules.config.json", ROOT / "taxonomy" / "taxonomy.yaml")
    return pipeline.run(PipelineInput(analysis_id="AR-20260101-000000", sources=sources))


# --- FT004 positives -------------------------------------------------------

def test_recorded_pod_import_error_diagnoses():
    result = run(k8s_pod=read("INC-FT004-02", "pod.json"),
                 docker_output=read("INC-FT004-02", "previous.log"))
    assert result.status == "diagnosed"
    assert result.selected.label == "import_error"


def test_recorded_ci_import_error_diagnoses():
    result = run(ci_log=read("INC-FT004-03", "ci_log.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "import_error"


def test_traceback_import_error_diagnoses():
    result = run(traceback=TRACEBACK)
    assert result.status == "diagnosed"
    assert result.selected.label == "import_error"


def test_flipped_fixture_import_error_diagnoses():
    result = run(traceback=read("INC-FT004-01", "traceback.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "import_error"


# --- FT004 negatives -------------------------------------------------------

def test_handled_import_with_fallback_abstains():
    log = TRACEBACK + "optional feature disabled, continuing\nserver ready\n"
    assert run(traceback=log).status == "abstained"


def test_optional_dependency_fallback_abstains():
    log = (
        "Traceback (most recent call last):\n"
        '  File "/app/app/main.py", line 3, in <module>\n'
        "    from fastjson import dumps\n"
        "ImportError: cannot import name 'dumps' from 'fastjson' "
        "(/usr/local/lib/python3.12/site-packages/fastjson/__init__.py)\n"
        "falling back to stdlib json\n"
    )
    assert run(traceback=log).status == "abstained"


def test_circular_import_abstains():
    log = TRACEBACK.replace(
        "from 'collections' (/usr/local/lib/python3.12/collections/__init__.py)",
        "from partially initialized module 'collections' "
        "(most likely due to a circular import)")
    assert run(traceback=log).status == "abstained"


def test_unknown_location_abstains():
    log = TRACEBACK.replace(
        "(/usr/local/lib/python3.12/collections/__init__.py)",
        "(unknown location)")
    assert run(traceback=log).status == "abstained"


def test_two_cannot_import_lines_abstain():
    assert run(traceback=TRACEBACK + TRACEBACK).status == "abstained"


def test_module_not_found_stays_missing_dependency():
    log = (
        "Traceback (most recent call last):\n"
        '  File "/app/app/main.py", line 3, in <module>\n'
        "    import requests\n"
        "ModuleNotFoundError: No module named 'requests'\n"
    )
    result = run(traceback=log)
    assert result.status == "diagnosed"
    assert result.selected.label == "missing_dependency"


def test_container_log_without_crashed_pod_abstains():
    assert run(docker_output=read("INC-FT004-02", "previous.log")).status == "abstained"


def test_container_log_handled_after_crash_line_abstains():
    result = run(k8s_pod=read("INC-FT004-02", "pod.json"),
                 docker_output=read("INC-FT004-02", "previous.log") + "handled\n")
    assert result.status == "abstained"


# --- FT008 positives -------------------------------------------------------

def test_recorded_not_supplied_diagnoses_honest_label():
    result = run(ci_log=read("INC-FT008-02", "ci_log.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "missing_required_input_or_secret"


def test_not_supplied_shape_diagnoses():
    result = run(ci_log=NOT_SUPPLIED)
    assert result.status == "diagnosed"
    assert result.selected.label == "missing_required_input_or_secret"


def test_flipped_fixture_not_supplied_diagnoses():
    result = run(ci_log=read("INC-FT008-01", "ci_log.txt"))
    assert result.status == "diagnosed"
    assert result.selected.label == "missing_required_input_or_secret"


# --- FT008 negatives -------------------------------------------------------

def test_echoed_phrase_in_passing_step_abstains():
    log = (
        "echo 'Error: Input required and not supplied: api-key'\n"
        "Error: Input required and not supplied: api-key\n"
        "step finished successfully\n"
        "##[notice]all green\n"
    )
    assert run(ci_log=log).status == "abstained"


def test_present_but_empty_secret_abstains():
    log = (
        "Run deploy\n"
        "API_KEY is set but empty, skipping deploy\n"
        "Error: Process completed with exit code 1.\n"
    )
    assert run(ci_log=log).status == "abstained"


def test_not_supplied_without_exit_line_abstains():
    log = "Error: Input required and not supplied: api-key\nretrying with default\n"
    assert run(ci_log=log).status == "abstained"


def test_runtime_missing_env_is_not_ft008():
    log = (
        "Traceback (most recent call last):\n"
        '  File "/app/app/main.py", line 3, in <module>\n'
        "    key = os.environ['API_KEY']\n"
        "KeyError: 'API_KEY'\n"
    )
    result = run(ci_log=log)
    assert result.status == "abstained" or result.selected.label != \
        "missing_required_input_or_secret"
