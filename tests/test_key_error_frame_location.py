from __future__ import annotations

from pathlib import Path
from typing import List

import pytest

from extractors.frame_paths import is_library_frame
from pipeline import AnalysisPipeline, PipelineInput

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_CONFIG_PATH = PROJECT_ROOT / "rules" / "rules.config.json"
TAXONOMY_PATH = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"


@pytest.fixture(scope="module")
def pipeline() -> AnalysisPipeline:
    return AnalysisPipeline.from_config_files(
        rules_config_path=RULES_CONFIG_PATH,
        taxonomy_path=TAXONOMY_PATH,
    )


def _observations_of_kind(result, kind: str) -> List[object]:
    return [observation for observation in result.observations if observation.kind == kind]


# إطار المكتبة (os.py) هو اللي بيرمي الـ KeyError، لكن مكان الخطأ في كود
# المستخدم هو إطار التطبيق اللي نادى os.environ["PORT"].
TRACEBACK_WITH_LIBRARY_FRAME = """\
Traceback (most recent call last):
  File "/srv/app/main.py", line 18, in <module>
    PORT = int(os.environ["PORT"])
  File "/usr/local/lib/python3.11/os.py", line 679, in __getitem__
    raise KeyError(key) from None
KeyError: 'PORT'
"""


def test_key_error_location_is_the_application_frame(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-001",
            sources={"traceback": TRACEBACK_WITH_LIBRARY_FRAME},
        )
    )

    observations = _observations_of_kind(result, "key_error")
    assert len(observations) == 1
    assert observations[0].location.file == "/srv/app/main.py"
    assert observations[0].location.line == 18


# tracebacks متسلسلة: إطارات البلوك الأول مينفعش تتسرب للـ KeyError التاني.
CHAINED_TRACEBACKS = """\
Traceback (most recent call last):
  File "/app/config.py", line 42, in <module>
    port = int(os.environ["PORT"])
KeyError: 'PORT'

During handling of the above exception, another exception occurred:

Traceback (most recent call last):
  File "/app/config.py", line 51, in <module>
    secret = os.environ["SECRET_KEY"]
KeyError: 'SECRET_KEY'
"""


def test_key_error_location_is_scoped_to_the_current_traceback_block(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-002",
            sources={"traceback": CHAINED_TRACEBACKS},
        )
    )

    observations = _observations_of_kind(result, "key_error")
    assert [
        (observation.data["key"], observation.location.file, observation.location.line)
        for observation in observations
    ] == [
        ("PORT", "/app/config.py", 42),
        ("SECRET_KEY", "/app/config.py", 51),
    ]


# لو كل الإطارات مكتبات، مفيش إطار تطبيقي نختاره: بنرجع لآخر إطار بدل ما
# نسيب الموقع فاضي، عشان السلوك القديم ميتغيرش في الحالة دي.
TRACEBACK_WITH_ONLY_LIBRARY_FRAMES = """\
Traceback (most recent call last):
  File "/usr/local/lib/python3.11/site-packages/uvicorn/main.py", line 12, in <module>
    CONFIG = os.environ["UVICORN_CONFIG"]
KeyError: 'UVICORN_CONFIG'
"""


def test_key_error_location_falls_back_to_last_frame_when_all_frames_are_library(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-003",
            sources={"traceback": TRACEBACK_WITH_ONLY_LIBRARY_FRAMES},
        )
    )

    observations = _observations_of_kind(result, "key_error")
    assert len(observations) == 1
    assert observations[0].location.file == "/usr/local/lib/python3.11/site-packages/uvicorn/main.py"
    assert observations[0].location.line == 12


MODULE_NOT_FOUND_WITH_LIBRARY_FRAME = """\
Traceback (most recent call last):
  File "/app/app/client.py", line 9, in <module>
    import httpx
  File "/usr/local/lib/python3.11/site-packages/httpx/__init__.py", line 3, in <module>
    from ._client import Client
ModuleNotFoundError: No module named 'httpx'
"""


def test_module_not_found_location_is_the_application_frame(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-004",
            sources={"traceback": MODULE_NOT_FOUND_WITH_LIBRARY_FRAME},
        )
    )

    observations = _observations_of_kind(result, "module_not_found_error")
    assert len(observations) == 1
    assert observations[0].location.file == "/app/app/client.py"
    assert observations[0].location.line == 9


# =============================================================================
# تصنيف المسار نفسه: القاعدة بتشتغل على مكوّنات المسار بعد توحيد الفواصل، مش
# على نص المسار. القايمة دي بتثبّت الحالات اللي المفروض تفضل شغالة (POSIX
# stdlib، venv في مسار غريب، Windows، macOS framework، frozen) والحالات اللي
# مينفعش تتغلط فيها (مجلد مشروع اسمه lib/python_utils، أو python3).
# =============================================================================

LIBRARY_FRAME_PATHS = [
    "/usr/local/lib/python3.11/os.py",
    "/usr/lib/python3/os.py",
    "/usr/lib64/python3.12/os.py",
    "/usr/local/lib/python3.13t/os.py",
    r"C:\Python313t\Lib\os.py",
    "/opt/weird prefix/venvs/app-env/lib/python3.11/os.py",
    r"C:\Python311\Lib\os.py",
    r"C:\venvs\app\Lib\site-packages\requests\api.py",
    "/Library/Frameworks/Python.framework/Versions/3.11/lib/python3.11/os.py",
    "<frozen os>",
    "<frozen importlib._bootstrap>",
    "<string>",
]

APPLICATION_FRAME_PATHS = [
    "/srv/app/main.py",
    "main.py",
    "/app/app/config.py",
    "/srv/app/lib/python_utils/helpers.py",
    r"C:\projects\lib\python_utils\helpers.py",
    "/home/dev/python3/app.py",
    "/srv/app/vendor/requests/models.py",
]


@pytest.mark.parametrize("file_path", LIBRARY_FRAME_PATHS)
def test_library_frame_paths_are_classified_as_library(file_path):
    assert is_library_frame(file_path) is True


@pytest.mark.parametrize("file_path", APPLICATION_FRAME_PATHS)
def test_application_frame_paths_are_not_classified_as_library(file_path):
    assert is_library_frame(file_path) is False


@pytest.mark.parametrize("file_path", [None, ""])
def test_missing_path_is_not_a_library_frame(file_path):
    assert is_library_frame(file_path) is False


WINDOWS_TRACEBACK = r"""Traceback (most recent call last):
  File "C:\app\main.py", line 18, in <module>
    PORT = int(os.environ["PORT"])
  File "C:\Python311\Lib\os.py", line 679, in __getitem__
    raise KeyError(key) from None
KeyError: 'PORT'
"""


def test_key_error_location_is_the_application_frame_on_windows_paths(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-005",
            sources={"traceback": WINDOWS_TRACEBACK},
        )
    )

    observations = _observations_of_kind(result, "key_error")
    assert len(observations) == 1
    assert observations[0].location.file == r"C:\app\main.py"
    assert observations[0].location.line == 18


WINDOWS_MODULE_NOT_FOUND_TRACEBACK = r"""Traceback (most recent call last):
  File "C:\app\client.py", line 9, in <module>
    import httpx
  File "C:\venvs\app\Lib\site-packages\httpx\__init__.py", line 3, in <module>
    from ._client import Client
ModuleNotFoundError: No module named 'httpx'
"""


def test_module_not_found_location_is_the_application_frame_on_windows_paths(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-006",
            sources={"traceback": WINDOWS_MODULE_NOT_FOUND_TRACEBACK},
        )
    )

    observations = _observations_of_kind(result, "module_not_found_error")
    assert len(observations) == 1
    assert observations[0].location.file == r"C:\app\client.py"
    assert observations[0].location.line == 9


APP_PATH_THAT_LOOKS_LIKE_STDLIB_TRACEBACK = """\
Traceback (most recent call last):
  File "/srv/app/lib/python_utils/helpers.py", line 21, in <module>
    TOKEN = os.environ["TOKEN"]
  File "/usr/local/lib/python3.11/os.py", line 679, in __getitem__
    raise KeyError(key) from None
KeyError: 'TOKEN'
"""


def test_project_directory_named_lib_python_utils_stays_an_application_frame(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-007",
            sources={"traceback": APP_PATH_THAT_LOOKS_LIKE_STDLIB_TRACEBACK},
        )
    )

    observations = _observations_of_kind(result, "key_error")
    assert len(observations) == 1
    assert observations[0].location.file == "/srv/app/lib/python_utils/helpers.py"
    assert observations[0].location.line == 21


WINDOWS_STDLIB_MODULE_NOT_FOUND_TRACEBACK = r"""Traceback (most recent call last):
  File "C:\app\client.py", line 9, in <module>
    import httpx
  File "C:\Python311\Lib\importlib\__init__.py", line 3, in <module>
    from . import _bootstrap
ModuleNotFoundError: No module named 'httpx'
"""


def test_module_not_found_location_skips_windows_stdlib_frame(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-008",
            sources={"traceback": WINDOWS_STDLIB_MODULE_NOT_FOUND_TRACEBACK},
        )
    )

    observations = _observations_of_kind(result, "module_not_found_error")
    assert len(observations) == 1
    assert observations[0].location.file == r"C:\app\client.py"
    assert observations[0].location.line == 9


def test_both_extractors_share_one_library_frame_rule():
    from extractors import missing_dependency_extractor, missing_env_extractor

    assert missing_env_extractor.is_library_frame is is_library_frame
    assert missing_dependency_extractor.is_library_frame is is_library_frame


FREE_THREADED_TRACEBACK = """\
Traceback (most recent call last):
  File "/srv/app/main.py", line 18, in <module>
    PORT = int(os.environ["PORT"])
  File "/usr/local/lib/python3.13t/os.py", line 679, in __getitem__
    raise KeyError(key) from None
KeyError: 'PORT'
"""


def test_key_error_location_skips_free_threaded_stdlib_frame(pipeline):
    result = pipeline.run(
        PipelineInput(
            analysis_id="AR-TEST-FRAME-009",
            sources={"traceback": FREE_THREADED_TRACEBACK},
        )
    )

    observations = _observations_of_kind(result, "key_error")
    assert len(observations) == 1
    assert observations[0].location.file == "/srv/app/main.py"
    assert observations[0].location.line == 18
