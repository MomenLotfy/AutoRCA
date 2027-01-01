# AutoRCA image: analyzes saved evidence files; no kubectl by design.
# For live k8s collection, use the local install (it needs your
# kubectl and cluster credentials, which do not belong in here).
#
# CLI mode (default entrypoint), evidence mounted read-only:
#   docker run --rm --network none -v "$PWD:/data:ro" autorca \
#     analyze --k8s-pod pod.json
#
# Web mode (same image, entrypoint override). The token and the
# allowed roots are mandatory exactly as in the local install; this
# image bakes in neither a default token nor default roots, and the
# server refuses to start without them:
#   docker run --rm -p 127.0.0.1:5000:5000 \
#     -e AUTORCA_WEB_HOST=0.0.0.0 \
#     -e AUTORCA_ALLOWED_ROOTS=/data \
#     -e AUTORCA_WEB_TOKEN_FILE=/run/secrets/autorca_token \
#     -v "$PWD/evidence:/data:ro" \
#     -v "$PWD/autorca_token:/run/secrets/autorca_token:ro" \
#     --entrypoint python autorca /app/web_app.py
# AUTORCA_WEB_TOKEN (env) also works; a mounted token file keeps the
# secret out of docker inspect environment output. Publish the port
# on loopback only unless a TLS-terminating proxy fronts it.
# Optional history: add -e AUTORCA_HISTORY_DIR=/history and a named
# volume at /history. The image ships /history owned by uid 10001
# with mode 0700, and a fresh named volume inherits that; the store
# refuses wider permissions and never chmods for you, so a bind mount
# must already be 0700 and owned by uid 10001 or history reports
# stored:false while the diagnosis still succeeds.
#
# No HEALTHCHECK: the default mode is a one-shot CLI, and the web
# mode requires a token, so an unauthenticated probe could only ever
# prove the port answers 401. Probe from outside with the token.
#
# Base pinned by manifest-list digest (python:3.12-slim, resolved
# 2026-12-30). Update deliberately: resolve the new digest, rebuild,
# rerun the image smoke, and record the change in the changelog.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements-runtime.txt .
RUN pip install --no-cache-dir -r requirements-runtime.txt
# Allowlist copy: runtime code and data only. No tests, lab, docs,
# evaluation corpus, dead scaffolding (api/, persistence/, alembic/),
# recordings, or .env files enter the image.
COPY autorca.py pipeline.py version.py web_app.py ./
COPY access/ access/
COPY cli/ cli/
COPY collectors/ collectors/
COPY config/ config/
COPY drift/ drift/
COPY engine/ engine/
COPY evidence/ evidence/
COPY extractors/ extractors/
COPY llm/ llm/
COPY rca_request/ rca_request/
COPY redaction/ redaction/
COPY reporting/ reporting/
COPY rules/ rules/
COPY schemas/ schemas/
COPY taxonomy/ taxonomy/
COPY validation/ validation/
COPY web/ web/
# An empty repository: analyze requires one even without a diff.
RUN git init -q /app && useradd --uid 10001 --create-home autorca && chown -R autorca /app && mkdir -p /data /history && chown autorca /data /history && chmod 700 /history
USER autorca
WORKDIR /data
EXPOSE 5000
ENTRYPOINT ["python", "/app/autorca.py"]
