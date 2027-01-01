"""Wave 6b: the published-image contract, pinned in the repo.

These tests read Dockerfile/requirements/CI as text: they run in the
normal suite without Docker and fail if the image contract drifts
(unpinned base, COPY . ., pytest in runtime, kubectl, baked token or
roots, root user). The CI docker-image job proves the built image
itself: version, no pytest/.env/tests/kubectl, uid 10001, web refusal
without roots/token, and a web-mode smoke.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_base_image_pinned_by_digest():
    assert re.search(
        r"(?m)^FROM python:3\.12-slim@sha256:[0-9a-f]{64}$", DOCKERFILE
    )


def test_allowlist_copy_only():
    assert "COPY . ." not in DOCKERFILE
    for forbidden in ("tests", "lab", "docs", "evaluation", "api",
                      "persistence", "alembic", ".env"):
        assert not re.search(
            rf"(?m)^COPY {re.escape(forbidden)}[/ ]", DOCKERFILE
        ), forbidden
    for required in ("autorca.py", "pipeline.py", "version.py",
                     "web_app.py", "cli/", "collectors/", "engine/",
                     "extractors/", "redaction/", "reporting/",
                     "rules/", "schemas/", "taxonomy/", "validation/",
                     "web/", "access/", "config/", "evidence/",
                     "llm/", "rca_request/", "drift/"):
        assert required in DOCKERFILE, required


def test_runtime_requirements_have_no_pytest():
    runtime = (REPO_ROOT / "requirements-runtime.txt").read_text(
        encoding="utf-8"
    )
    lines = [ln.strip() for ln in runtime.splitlines() if ln.strip()]
    assert lines and not any("pytest" in ln for ln in lines)
    assert "requirements-runtime.txt" in DOCKERFILE
    dev = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
    for line in lines:
        assert line in dev, line
    assert "pytest" in dev


def test_no_kubectl_no_baked_token_or_roots_non_root():
    assert not re.search(r"install[^\n]*kubectl", DOCKERFILE)
    assert not re.search(r"(?m)^ENV .*AUTORCA_(WEB_TOKEN|ALLOWED_ROOTS)", DOCKERFILE)
    assert re.search(r"(?m)^USER autorca$", DOCKERFILE)
    assert "--uid 10001" in DOCKERFILE
    assert re.search(r"(?m)^EXPOSE 5000$", DOCKERFILE)


def test_ci_asserts_image_contents_and_web_mode():
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text(
        encoding="utf-8"
    )
    assert "autorca 0.3.0" in ci
    assert "find_spec('pytest')" in ci
    assert "web started without roots/token" in ci
    assert "Web mode smoke" in ci
    assert "packages: write" not in ci


def test_publish_workflow_is_tag_only_and_least_privilege():
    publish = (
        REPO_ROOT / ".github" / "workflows" / "publish.yml"
    ).read_text(encoding="utf-8")
    assert 'tags: ["v*.*.*"]' in publish
    assert "branches:" not in publish
    assert "pull_request" not in publish
    assert len(re.findall(r"(?m)^[ ]+packages: write$", publish)) == 1
    assert "ghcr.io/momenlotfy/autorca" in publish
    assert "secrets.GITHUB_TOKEN" in publish
    assert "tag" in publish and "version.py" in publish
    # Actions pinned by SHA, not floating tags.
    for line in publish.splitlines():
        if "uses:" in line:
            assert re.search(r"@[0-9a-f]{40}\b", line), line
