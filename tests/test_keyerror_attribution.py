"""Sprint 6 — KeyError attribution: positive/negative matrix.

كل اختبار هنا بيثبت حاجة واحدة في عقد الإسناد: نوع الـlookup، أو السياق، أو
الهوية الدلالية للـdedup. التأكيد دايمًا على الحقلين مع القرار، عشان أي انحراف
في التصنيف يبان حتى لو القرار ما اتغيرش.

Design: docs/adr/0014-sprint6-keyerror-attribution.md
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pipeline import AnalysisPipeline, PipelineInput

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_CONFIG_PATH = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"

ANALYSIS_ID = "AR20261220-001"


@pytest.fixture(scope="module")
def pipeline() -> AnalysisPipeline:
    return AnalysisPipeline.from_config_files(
        rules_config_path=RULES_CONFIG_PATH,
        taxonomy_path=TAXONOMY_PATH,
    )


def run(pipeline: AnalysisPipeline, text: str, source: str = "docker_output"):
    return pipeline.run(PipelineInput(analysis_id=ANALYSIS_ID, sources={source: text}))


def only_observation(result):
    assert len(result.observations) == 1, result.observations
    return result.observations[0]


def assert_abstains(result) -> None:
    assert result.selected is None


def assert_diagnoses(result, failure_type_id: str = "FT001", confidence: float = 0.55) -> None:
    selected = result.selected
    assert selected is not None, "expected a diagnosis"
    assert selected.failure_type_id == failure_type_id
    assert result.selected.score == pytest.approx(confidence)


# ---------------------------------------------------------------------------
# Fixtures: environment lookups that must keep diagnosing
# ---------------------------------------------------------------------------

ENV_DIRECT = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/db.py", line 23, in connect
api-1  |     dsn = os.environ["DATABASE_URL"]
api-1  | KeyError: 'DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_ALIASED_MODULE = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/db.py", line 23, in connect
api-1  |     dsn = o.environ["DATABASE_URL"]
api-1  |   File "/usr/local/lib/python3.11/os.py", line 679, in __getitem__
api-1  |     raise KeyError(key) from None
api-1  | KeyError: 'DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_FROM_IMPORT = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/db.py", line 23, in connect
api-1  |     dsn = environ["DATABASE_URL"]
api-1  |   File "/usr/local/lib/python3.11/os.py", line 679, in __getitem__
api-1  |     raise KeyError(key) from None
api-1  | KeyError: 'DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_FROM_IMPORT_AS = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/db.py", line 23, in connect
api-1  |     dsn = env["DATABASE_URL"]
api-1  |   File "/usr/local/lib/python3.11/os.py", line 679, in __getitem__
api-1  |     raise KeyError(key) from None
api-1  | KeyError: 'DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_VIA_WRAPPER = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/main.py", line 5, in <module>
api-1  |     port = require("PORT")
api-1  |   File "/app/app/config.py", line 34, in require
api-1  |     return os.environ[name]
api-1  | KeyError: 'PORT'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_FROZEN_WITH_RAISE = """\
api-1  | Traceback (most recent call last):
api-1  |   File "<frozen os>", line 679, in __getitem__
api-1  |     raise KeyError(key) from None
api-1  | KeyError: 'DOCKER_DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_FROZEN_WITHOUT_RAISE = """\
api-1  | Traceback (most recent call last):
api-1  |   File "<frozen os>", line 679, in __getitem__
api-1  | KeyError: 'DOCKER_DATABASE_URL'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_DOTTED_KEY = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 9, in load
api-1  |     host = os.environ["APP.DB.HOST"]
api-1  | KeyError: 'APP.DB.HOST'
api-1  | ERROR:    Application startup failed. Exiting.
"""

# ---------------------------------------------------------------------------
# Fixtures: mapping access and unprovable cases
# ---------------------------------------------------------------------------

DICT_ACCESS = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 5, in load
api-1  |     db = settings["DB"]
api-1  | KeyError: 'DB'
api-1  | ERROR:    Application startup failed. Exiting.
"""

DICT_ACCESS_NO_CONTEXT = """\
Traceback (most recent call last):
  File "/app/app/config.py", line 5, in load
    db = settings["DB"]
KeyError: 'DB'
"""

NESTED_DICT = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 5, in load
api-1  |     host = settings["db"]["host"]
api-1  | KeyError: 'host'
api-1  | ERROR:    Application startup failed. Exiting.
"""

CUSTOM_GETITEM = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 9, in load
api-1  |     db = Config()["DB"]
api-1  |   File "/app/app/config.py", line 4, in __getitem__
api-1  |     raise KeyError(name)
api-1  | KeyError: 'DB'
api-1  | ERROR:    Application startup failed. Exiting.
"""

THIRD_PARTY = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/srv/app/api.py", line 7, in handler
api-1  |     tok = client.header("TOKEN")
api-1  |   File "/usr/local/lib/python3.10/site-packages/fakeclient.py", line 5, in header
api-1  |     return self._headers[name]
api-1  | KeyError: 'TOKEN'
api-1  | ERROR:    Application startup failed. Exiting.
"""

HYPHEN_KEY = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/srv/app/mw.py", line 12, in add
api-1  |     rid = headers["X-Request-ID"]
api-1  | KeyError: 'X-Request-ID'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENVIRON_NAME_WITHOUT_E2 = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 7, in load
api-1  |     host = environ["DB_HOST"]
api-1  | KeyError: 'DB_HOST'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_OTHER_KEY_ON_LINE = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 7, in load
api-1  |     db = os.environ["OTHER"] + settings["DB"]
api-1  | KeyError: 'DB'
api-1  | ERROR:    Application startup failed. Exiting.
"""

ENV_TWO_SUBSCRIPTS_SAME_KEY = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 7, in load
api-1  |     db = os.environ["DB"] + settings["DB"]
api-1  | KeyError: 'DB'
api-1  | ERROR:    Application startup failed. Exiting.
"""

BARE_MESSAGE = "KeyError: 'DB'\n"

GETENV_ALONE = """\
Traceback (most recent call last):
  File "/app/app/config.py", line 3, in load
    value = os.getenv("DB")
AttributeError: 'NoneType' object has no attribute 'split'
"""

INT_KEY = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 5, in load
api-1  |     db = settings[3]
api-1  | KeyError: 3
api-1  | ERROR:    Application startup failed. Exiting.
"""

# ---------------------------------------------------------------------------
# Fixtures: context
# ---------------------------------------------------------------------------

PASSING_ECHO = """\
ci-test-1  | ============================= test session starts ==============================
ci-test-1  | tests/test_config.py::test_missing_env_raises PASSED                      [ 12%]
ci-test-1  | ---------- Captured log call ----------
ci-test-1  | Traceback (most recent call last):
ci-test-1  |   File "/app/app/config.py", line 34, in require
ci-test-1  |     return os.environ[name]
ci-test-1  | KeyError: 'SMTP_HOST'
ci-test-1  | ============================== 42 passed in 3.11s ==============================
"""

FAILED_TEST_ENV = """\
Run python -m pytest -q
2026-02-03T11:02:44.901Z  =================================== FAILURES ===================================
2026-02-03T11:02:44.901Z  _____________________________ test_session_signing ______________________________
2026-02-03T11:02:44.901Z  tests/test_config.py:14: in test_session_signing
2026-02-03T11:02:44.901Z      secret = os.environ["SECRET_KEY"]
2026-02-03T11:02:44.901Z  E   KeyError: 'SECRET_KEY'
2026-02-03T11:02:44.901Z  FAILED tests/test_config.py::test_session_signing
2026-02-03T11:02:44.902Z  ============================== 1 failed, 11 passed in 0.58s ==============================
"""

ECHO_INSIDE_FAILING_RUN = """\
Run python -m pytest -q
2026-06-01T10:00:00.100Z  ---------- Captured log call ----------
2026-06-01T10:00:00.100Z  Traceback (most recent call last):
2026-06-01T10:00:00.100Z    File "/app/app/config.py", line 34, in require
2026-06-01T10:00:00.100Z      return os.environ[name]
2026-06-01T10:00:00.100Z  KeyError: 'SMTP_HOST'
2026-06-01T10:00:00.101Z  ============================== 1 failed, 41 passed in 3.11s ==============================
"""

FAILED_TEST_WITH_ASSERT_ENV = """\
Run python -m pytest -q
2026-04-01T10:00:00.100Z  =================================== FAILURES ===================================
2026-04-01T10:00:00.100Z  _____________________________ test_port ___________________________________
2026-04-01T10:00:00.100Z  tests/test_config.py:31: in test_port
2026-04-01T10:00:00.100Z      assert os.environ["PORT"] == "8000"
2026-04-01T10:00:00.100Z  E   KeyError: 'PORT'
2026-04-01T10:00:00.100Z  FAILED tests/test_config.py::test_port
2026-04-01T10:00:00.101Z  ============================== 1 failed, 8 passed in 0.42s ==============================
"""

MARKER_IN_ANOTHER_BLOCK = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/config.py", line 5, in load
api-1  |     dsn = os.environ["DATABASE_URL"]
api-1  | KeyError: 'DATABASE_URL'
worker-1  | ERROR:    Application startup failed. Exiting.
"""

MARKER_INSIDE_TEST_BLOCK = """\
ci-test-1  | tests/test_boot.py::test_startup_failure PASSED
ci-test-1  | ---------- Captured log call ----------
ci-test-1  | Traceback (most recent call last):
ci-test-1  |   File "/app/app/main.py", line 18, in <module>
ci-test-1  |     port = int(os.environ["PORT"])
ci-test-1  | KeyError: 'PORT'
ci-test-1  | ERROR:    Application startup failed. Exiting.
ci-test-1  | ============================== 42 passed in 3.11s ==============================
"""

GENERIC_SUBPROCESS_EXIT = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/app/app/main.py", line 18, in <module>
api-1  |     port = int(os.environ["PORT"])
api-1  | KeyError: 'PORT'
helper-1 exited with code 1
"""

APP_PROCESS_EXIT = """\
web-1  | Traceback (most recent call last):
web-1  |   File "/app/connect.py", line 38, in <module>
web-1  |     DATABASE_URL = os.environ["DOCKER_DATABASE_URL"]
web-1  | KeyError: 'DOCKER_DATABASE_URL'
web-1 exited with code 1
"""

# ---------------------------------------------------------------------------
# Fixtures: deduplication
# ---------------------------------------------------------------------------

SAME_KEY_TWO_BLOCKS = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/srv/app/cache.py", line 4, in get
api-1  |     return self._data["PORT"]
api-1  | KeyError: 'PORT'
api-1  | Traceback (most recent call last):
api-1  |   File "/srv/app/main.py", line 18, in <module>
api-1  |     bind_port = int(os.environ["PORT"])
api-1  | KeyError: 'PORT'
api-1  | ERROR:    Application startup failed. Exiting.
"""

REPEATED_IN_ONE_BLOCK = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/srv/app/main.py", line 18, in <module>
api-1  |     bind_port = int(os.environ["PORT"])
api-1  | KeyError: 'PORT'
api-1  | KeyError: 'PORT'
api-1  | ERROR:    Application startup failed. Exiting.
"""

TWO_TRACEBACKS_ONE_SECTION = """\
ci-test-1  | ---------- Captured log call ----------
ci-test-1  | Traceback (most recent call last):
ci-test-1  |   File "/srv/app/cache.py", line 4, in get
ci-test-1  |     return self._data["PORT"]
ci-test-1  | KeyError: 'PORT'
ci-test-1  | Traceback (most recent call last):
ci-test-1  |   File "/srv/app/main.py", line 18, in <module>
ci-test-1  |     bind_port = int(os.environ["PORT"])
ci-test-1  | KeyError: 'PORT'
"""

CHAINED_SAME_KEY = """\
api-1  | Traceback (most recent call last):
api-1  |   File "/srv/app/config.py", line 42, in <module>
api-1  |     port = int(os.environ["PORT"])
api-1  | KeyError: 'PORT'
api-1  |
api-1  | During handling of the above exception, another exception occurred:
api-1  |
api-1  | Traceback (most recent call last):
api-1  |   File "/srv/app/config.py", line 51, in <module>
api-1  |     secret = os.environ["PORT"]
api-1  | KeyError: 'PORT'
api-1  | ERROR:    Application startup failed. Exiting.
"""


# ---------------------------------------------------------------------------
# Environment lookups that must keep diagnosing
# ---------------------------------------------------------------------------

def test_direct_os_environ_is_env_lookup(pipeline):
    result = run(pipeline, ENV_DIRECT)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "env_lookup"
    assert observation.data["lookup_evidence"] == "env_source_operation"
    assert observation.data["context_kind"] == "production"
    assert_diagnoses(result)


@pytest.mark.parametrize(
    "fixture",
    [ENV_ALIASED_MODULE, ENV_FROM_IMPORT, ENV_FROM_IMPORT_AS],
    ids=["module-alias", "from-import", "from-import-as"],
)
def test_aliased_environ_is_env_lookup_through_the_os_frame(pipeline, fixture):
    result = run(pipeline, fixture)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "env_lookup"
    assert observation.data["lookup_evidence"] == "env_module_getitem_raise"
    assert_diagnoses(result)


def test_env_access_through_wrapper_is_env_lookup(pipeline):
    result = run(pipeline, ENV_VIA_WRAPPER)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "env_lookup"
    assert_diagnoses(result)


def test_frozen_os_frame_with_raise_line_is_env_lookup(pipeline):
    result = run(pipeline, ENV_FROZEN_WITH_RAISE)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "env_lookup"
    assert observation.data["lookup_evidence"] == "env_module_getitem_raise"
    assert_diagnoses(result)


def test_frozen_os_frame_without_raise_line_is_unknown(pipeline):
    result = run(pipeline, ENV_FROZEN_WITHOUT_RAISE)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "unknown"
    assert_abstains(result)


def test_quoted_key_with_dots_is_extracted_and_diagnoses(pipeline):
    result = run(pipeline, ENV_DOTTED_KEY)
    observation = only_observation(result)
    assert observation.data["key"] == "APP.DB.HOST"
    assert observation.data["lookup_kind"] == "env_lookup"
    assert_diagnoses(result)


# ---------------------------------------------------------------------------
# Mapping access and unprovable cases
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "fixture",
    [DICT_ACCESS, NESTED_DICT, THIRD_PARTY, HYPHEN_KEY, ENVIRON_NAME_WITHOUT_E2, ENV_OTHER_KEY_ON_LINE],
    ids=["dict", "nested-dict", "third-party", "hyphen-key", "environ-name", "env-other-key"],
)
def test_non_environment_lookups_abstain(pipeline, fixture):
    result = run(pipeline, fixture)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] in ("mapping_access", "unknown")
    assert observation.data["lookup_kind"] != "env_lookup"
    assert_abstains(result)


def test_custom_getitem_is_unknown(pipeline):
    result = run(pipeline, CUSTOM_GETITEM)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "unknown"
    assert_abstains(result)


def test_two_env_subscripts_with_the_same_key_is_ambiguous(pipeline):
    result = run(pipeline, ENV_TWO_SUBSCRIPTS_SAME_KEY)
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "unknown"
    assert_abstains(result)


def test_bare_keyerror_message_is_unknown(pipeline):
    result = run(pipeline, BARE_MESSAGE, source="traceback")
    observation = only_observation(result)
    assert observation.data["lookup_kind"] == "unknown"
    assert observation.data["context_kind"] == "unknown"
    assert_abstains(result)


def test_os_getenv_never_produces_a_key_error_observation(pipeline):
    result = run(pipeline, GETENV_ALONE, source="traceback")
    assert result.observations == []
    assert_abstains(result)


def test_non_identifier_bare_key_is_out_of_scope(pipeline):
    result = run(pipeline, INT_KEY)
    assert result.observations == []
    assert_abstains(result)


# ---------------------------------------------------------------------------
# Context
# ---------------------------------------------------------------------------

def test_missing_context_is_not_production(pipeline):
    result = run(pipeline, DICT_ACCESS_NO_CONTEXT, source="traceback")
    observation = only_observation(result)
    assert observation.data["context_kind"] == "unknown"
    assert_abstains(result)


def test_passing_test_echo_is_not_a_diagnosis(pipeline):
    result = run(pipeline, PASSING_ECHO)
    observation = only_observation(result)
    assert observation.data["context_kind"] == "test_passed_echo"
    assert_abstains(result)


def test_failed_ci_test_with_env_lookup_still_diagnoses(pipeline):
    result = run(pipeline, FAILED_TEST_ENV, source="ci_log")
    observation = only_observation(result)
    assert observation.data["context_kind"] == "test_failed"
    assert observation.data["lookup_kind"] == "env_lookup"
    assert_diagnoses(result)


def test_echo_inside_failing_run_is_unknown(pipeline):
    result = run(pipeline, ECHO_INSIDE_FAILING_RUN, source="ci_log")
    observation = only_observation(result)
    assert observation.data["context_kind"] == "unknown"
    assert_abstains(result)


def test_assertion_vetoes_a_diagnosis(pipeline):
    result = run(pipeline, FAILED_TEST_WITH_ASSERT_ENV, source="ci_log")
    observation = only_observation(result)
    assert observation.data["context_kind"] == "assertion"
    assert_abstains(result)


def test_marker_from_another_process_is_not_production(pipeline):
    result = run(pipeline, MARKER_IN_ANOTHER_BLOCK)
    observation = only_observation(result)
    assert observation.data["context_kind"] == "unknown"
    assert_abstains(result)


def test_marker_inside_a_test_block_does_not_establish_production(pipeline):
    result = run(pipeline, MARKER_INSIDE_TEST_BLOCK)
    observation = only_observation(result)
    assert observation.data["context_kind"] == "test_passed_echo"
    assert_abstains(result)


def test_generic_subprocess_exit_is_not_production(pipeline):
    result = run(pipeline, GENERIC_SUBPROCESS_EXIT)
    observation = only_observation(result)
    assert observation.data["context_kind"] == "unknown"
    assert_abstains(result)


def test_application_process_exit_with_matching_label_is_production(pipeline):
    result = run(pipeline, APP_PROCESS_EXIT)
    observation = only_observation(result)
    assert observation.data["context_kind"] == "production"
    assert_diagnoses(result)


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def test_repeated_key_error_text_in_one_block_is_one_observation(pipeline):
    result = run(pipeline, REPEATED_IN_ONE_BLOCK)
    assert len(result.observations) == 1


def test_same_key_in_two_blocks_is_two_observations(pipeline):
    result = run(pipeline, SAME_KEY_TWO_BLOCKS)
    assert len(result.observations) == 2
    assert [o.data["lookup_kind"] for o in result.observations] == [
        "mapping_access",
        "env_lookup",
    ]
    assert_diagnoses(result)


def test_two_tracebacks_in_one_captured_section_are_two_observations(pipeline):
    result = run(pipeline, TWO_TRACEBACKS_ONE_SECTION)
    assert len(result.observations) == 2


def test_chained_tracebacks_with_the_same_key_are_two_observations(pipeline):
    result = run(pipeline, CHAINED_SAME_KEY)
    assert len(result.observations) == 2


def test_observation_data_records_the_attribution_fields(pipeline):
    result = run(pipeline, ENV_DIRECT)
    observation = only_observation(result)
    assert set(observation.data) == {"key", "lookup_kind", "lookup_evidence", "context_kind"}
