# AutoRCA Runbook

Operating AutoRCA 0.3.0: install, configure, upgrade, roll back, and
troubleshoot. Every command here matches the code at this version;
tests/test_docs_contract.py fails if the documented environment
variables or flags drift from the code. Release process lives in
docs/RELEASING.md, changes in CHANGELOG.md.

Two contracts never change silently: the deterministic engine decides
(the LLM only explains), and insufficient evidence means abstaining.
A wrong diagnosis is worse than an abstention.

## Install

### Local install (CLI, live Kubernetes collection, web)

    git clone https://github.com/MomenLotfy/AutoRCA.git
    cd AutoRCA
    bash install.sh
    autorca --version

install.sh is user-local, no sudo: it creates a venv at
~/.local/share/autorca/venv and a wrapper at ~/.local/bin/autorca
that points back at this checkout. The checkout is the installation;
do not move or delete it while the wrapper is in use. If
~/.local/bin is not on PATH, install.sh prints the export line to add.

Analyze saved evidence, or collect from a live pod (needs your own
kubectl and cluster credentials):

    autorca analyze --k8s-pod pod.json
    autorca k8s <pod> -n <namespace>

### Docker image (saved evidence only, no kubectl)

The image is published to GHCR on each release tag (vX.Y.Z) by
.github/workflows/publish.yml; branch pushes never publish. Pull
the release (available once that release tag is pushed), or build
locally:

    docker pull ghcr.io/momenlotfy/autorca:0.3.0

    docker build -t autorca .
    docker run --rm --network none -v "$PWD:/data:ro" autorca analyze --k8s-pod pod.json
    docker run --rm --network none autorca --version

There is no kubectl in the image by design: live collection needs
cluster credentials, which belong to the local install, not the
image. Web mode uses the same image with an entrypoint override; see
"Web" below.

### GitHub Action

Pin the action by commit SHA (a release tag, once one exists, is the
stable pin). The action needs fetch-depth 2 for the diff, and an
abstention fails the step only with fail-on-abstain: "true".

## Web

Token and allowed roots are mandatory always, including on loopback.
The server refuses to start without AUTORCA_ALLOWED_ROOTS, and a token
is always required; there is no unauthenticated mode.

    AUTORCA_ALLOWED_ROOTS=/path/to/evidence python3 web_app.py

It listens on 127.0.0.1:5000 by default (AUTORCA_WEB_HOST and
AUTORCA_WEB_PORT change that; PORT also works). Startup prints the
allowed roots, the history state, and the token file path, never the
token itself. Open http://127.0.0.1:5000/#t=<token> to sign the page
in without typing the token. API callers send the token in the
X-AutoRCA-Token header.

Web mode in the image (publish on loopback only unless a
TLS-terminating proxy fronts it):

    docker run --rm -p 127.0.0.1:5000:5000 \
      -e AUTORCA_WEB_HOST=0.0.0.0 \
      -e AUTORCA_ALLOWED_ROOTS=/data \
      -e AUTORCA_WEB_TOKEN_FILE=/run/secrets/autorca_token \
      -v "$PWD/evidence:/data:ro" \
      -v "$PWD/autorca_token:/run/secrets/autorca_token:ro" \
      --entrypoint python autorca /app/web_app.py

### Auto Analyze and API endpoints

Auto Analyze (`POST /api/auto-analyze`) takes a local repository path (a leading tilde is expanded, then the allowed-roots check applies) or `owner/repository`, and collects read-only from GitHub via the machine's `gh`, Docker, Kubernetes, and known local evidence files within an overall budget; each source reports collected or unavailable with its reason. `GET /api/github/runs` lists recent failed runs and `POST /api/github/diagnose` diagnoses one run URL/id; no GitHub token is entered, read, or stored. `GET /api/report` returns the opt-in diagnosis metrics summary (404 when metrics are off). All endpoints require the web token and pass the same Host/Origin/rate-limit checks.

### Token: sources and rotation

Sources, in order: AUTORCA_WEB_TOKEN (environment), then
AUTORCA_WEB_TOKEN_FILE (explicit file; missing file is an error),
then the default file $XDG_RUNTIME_DIR/autorca/web.token or
~/.config/autorca/web.token, generated 0600 on first start if absent.
A token file must be a regular file owned by the current user, mode
0600 or stricter, at least 16 characters, not a symlink; anything
else refuses startup with the path and the problem, never the value.

Rotate: stop the server, delete the token file, start again; a new
token is generated and written 0600. With AUTORCA_WEB_TOKEN, change
the environment value and restart. Old tokens stop working at
restart; there is no overlap window.

### Allowed roots layout

AUTORCA_ALLOWED_ROOTS is a colon-separated list of existing
directories; every entry must exist or startup refuses. Evidence
paths in requests are absolute and resolved only inside these roots.
Keep roots narrow: one directory per evidence source, read-only where
possible. Anything outside the roots, missing, or not permitted gets
one uniform refusal; there is no existence oracle. The CLI mirrors
this: --repo is the default root, --allow-root (repeatable) widens
it, and --print-roots shows the effective roots and exits.

### History (opt-in, off by default)

    AUTORCA_HISTORY_DIR=/absolute/path/to/history \
    AUTORCA_ALLOWED_ROOTS=/path/to/evidence python3 web_app.py

AUTORCA_HISTORY_DIR must be an absolute path. Records are redacted
summaries only (no raw evidence, paths, repo, or token), last 200
kept, in history.jsonl inside a 0700 directory with a 0600 file. A
directory with wider permissions, a symlink, or a foreign owner is
refused, never chmodded for you: fix the permissions yourself or
choose a new directory. Storage failure never loses the diagnosis;
the response reports history stored:false and the analysis still
succeeds. In the image, use a named volume at /history (the image
ships it 0700 owned by uid 10001; a bind mount must already match).

Back up history by copying the file while the server is stopped, or
accept that a live copy may miss the last record:

    cp /absolute/path/to/history/history.jsonl history-backup.jsonl

Restore by placing the file back with mode 0600 in a 0700 directory
before starting. Corrupt lines are skipped on read and dropped on
the next write.

### Limits

Rate limit: AUTORCA_RATE_LIMIT requests per client per
AUTORCA_RATE_WINDOW_SECONDS (defaults 10 per 60). File size:
AUTORCA_MAX_FILE_BYTES (default 8 MiB, hard ceiling 64 MiB; a larger
value refuses startup, it is not clamped). JSON request bodies are
capped at 64 KiB; multipart uploads at 32 MiB total with the per-file
cap above. Uploads are held in memory only and never written to disk.

### LLM explanation (optional)

The decision is deterministic with or without a model. Explanation
needs AUTORCA_LLM_MODEL and AUTORCA_LLM_API_KEY in the environment
(never in Git); AUTORCA_LLM_BASE_URL points at an OpenAI-compatible
gateway and defaults to https://api.openai.com/v1. Without them the
report still carries the full decision and says the explanation is
unavailable, with the reason.

## Upgrade and rollback

Local install: the checkout is the installation, so upgrade is a git
operation in that checkout, then rerun install.sh if requirements
changed:

    git pull
    bash install.sh
    autorca --version

Pin to a release instead of tracking main once tags exist:

    git fetch --tags
    git checkout v0.3.0
    bash install.sh

Roll back the same way: check out the previous tag (or commit) and
rerun install.sh. History files stay readable across these versions;
the history format only ever stores redacted summaries.

Image: rebuild from the checkout you want, or pin by digest so the
exact image is what runs. After a local build, read its digest and
run by digest:

    docker build -t autorca .
    docker image inspect autorca --format '{{index .RepoDigests 0}}'

The published image lands on GHCR only from a release tag; the
production pin is the digest form
ghcr.io/momenlotfy/autorca@sha256:<digest>, with the version tag as a
convenience only. Rolling back is running the previous digest.

What a version bump does not change: rules-config, the JSON report
schema, and the corpus schema are versioned separately (see
docs/RELEASING.md). A distribution upgrade does not silently change
diagnosis rules or the evaluation baseline.

## Exit codes and statuses

CLI exit codes: 0 diagnosed, 2 abstained, 1 analysis failed or other
failure, 3 unsupported platform, 64 usage error.

Abstained is a successful, honest outcome: the evidence did not meet
the standard for any diagnosis, and the report says why not and what
evidence would help. analysis_failed is different: the analysis
itself could not complete (for example every extractor failed on a
malformed source). Do not treat an abstention as a crash, and do not
treat analysis_failed as "no fault found".

## Troubleshooting

Startup refusals print one [error] line and exit 2:

- Refusing to start without AUTORCA_ALLOWED_ROOTS: set it to a
  colon-separated list of existing directories.
- Every entry in AUTORCA_ALLOWED_ROOTS must be an existing
  directory: fix or remove the bad entry; roots are checked before
  listening.
- Token file errors name the path and the problem (missing, symlink,
  wrong owner, wider than 0600, too short). Fix the file, or delete
  it and let a new token generate.
- AUTORCA_HISTORY_DIR must be an absolute path: use an absolute path
  or unset it to keep history off.
- The server could not listen: the address or port is taken; change
  AUTORCA_WEB_PORT or stop the other process.

HTTP responses:

- 401: missing or wrong token. Check which token source is in
  effect; rotation invalidates the old token at restart.
- 403: cross-origin request refused. Use the served page or a
  same-origin caller; do not proxy browser calls cross-origin.
- 421: unexpected Host header. Reach the server by the host it
  expects (loopback name or the configured host), not an alias.
- 429: rate limit hit (default 10 analyses per 60 seconds per
  client). Wait, or raise AUTORCA_RATE_LIMIT deliberately.
- 413: request or file too large. JSON bodies cap at 64 KiB,
  uploads at 32 MiB total and AUTORCA_MAX_FILE_BYTES per file.
- 400: malformed request: wrong types, path plus upload for the
  same source, empty upload, or a path outside the allowed roots
  (uniform refusal; it does not say whether the file exists).
- 500 with analysis_failed: the evidence could not be analyzed at
  all, for example a single malformed source. Fix the evidence;
  this is not an abstention.

History stored:false with a successful diagnosis means the history
directory was refused (permissions wider than 0700, symlink, foreign
owner) or unwritable. The diagnosis is unaffected; fix the directory
or unset AUTORCA_HISTORY_DIR.

Logs: the server and CLI write to stdout/stderr only; there is no log
file to rotate. Capture them with your process manager or container
runtime. Tokens and secrets are redacted from output and never
printed; if you see one, treat it as a bug and rotate the token.

Note for real-Git test fixtures: some hosts apply a system gitignore that excludes `.env`, which can make a fixture commit report nothing to commit; run such tests with `GIT_CONFIG_NOSYSTEM=1` or force-add the file.

## Verify an installation

    autorca --version
    python -m pytest tests -q
    python -m evaluation.gate

The gate must report no diff against the baseline. A diff after an
upgrade means diagnosis behavior changed; read CHANGELOG.md before
accepting it.
