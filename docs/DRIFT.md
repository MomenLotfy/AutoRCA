# Pre-deploy Drift Detection

`autorca drift` compares the configuration you are about to deploy
(the **declared** state) with what is actually running (the **actual**
state) and reports deterministic drift findings before the deploy, so
the classic post-deploy failures — missing env name, missing Secret,
wrong image tag, wrong port, wrong replica count, missing resource
limits — are caught while they are still cheap.

It is read-only. It never modifies a cluster, a compose project, or a
file, and it never reads env or Secret **values**: env names, Secret
and ConfigMap names and key names only.

## Usage

Declared manifests vs a saved snapshot of the cluster:

    kubectl get deployment,service,secret,configmap -n production -o yaml > actual.yaml
    autorca drift --declared deployment.yaml --declared service.yaml \
        --actual actual.yaml --actual-includes-objects

(`--declared` and `--actual` take files and are repeatable;
directories are not scanned. Multi-document YAML is supported, so one
combined manifest file works too.)

Declared manifests vs the live cluster (read-only `kubectl get` with
your own kubectl login; Secret/ConfigMap existence is probed with
`-o name`, so no secret value ever reaches AutoRCA):

    autorca drift --declared deployment.yaml --declared service.yaml \
        --live -n production [--context CONTEXT]

Declared compose vs running containers (`docker inspect` output) or
vs another compose file:

    docker inspect $(docker compose ps -q) > actual.json
    autorca drift --declared compose.yaml --actual actual.json

Required env names (one per line; anything after `=` is discarded
without being read):

    autorca drift --declared deployment.yaml --live -n production \
        --env-names required-env.txt

CI gate and machine-readable output:

    autorca drift --declared deployment.yaml --live -n production \
        --format json --fail-on-drift

## What is compared

For every declared workload (Deployment, StatefulSet, DaemonSet,
ReplicaSet, Job, CronJob, Pod, compose service) matched to an actual
one by kind and name (namespace must match when both sides state one):

- **Image** — repository and tag (a missing tag means `latest`;
  `docker.io/library/` prefixes are normalized); digest when both
  sides pin one.
- **Replicas** — declared vs actual `spec.replicas`, plus ready
  replicas below the declared count.
- **Container ports** and **Service ports** (port, targetPort,
  protocol, nodePort).
- **Env names** — declared names missing at runtime (high severity),
  runtime names that are not declared (low). Values are never
  compared and never read into the report.
- **Secret/ConfigMap references** — `valueFrom` key references,
  `envFrom`, and secret/configMap volumes: the referenced object must
  exist in the actual state, and a referenced key must exist in it
  when the actual snapshot carries key names. Optional references
  downgrade to low severity.
- **Resource limits and requests** — cpu (millicores normalized) and
  memory (Mi/Gi/M/G and raw bytes normalized). A declared limit with
  no actual value is high severity: the container runs unbounded.
- **Presence** — declared workload/Service/container absent from the
  actual state, and actual objects that are not declared.

Compose specifics: `ports`/`expose` (container side), `environment`
names, `deploy.replicas`, `deploy.resources` limits/reservations,
`cpus`/`mem_limit`, and `secrets`/`configs` references. Docker
inspect actual state is matched to compose services by the
`com.docker.compose.service` label. `env_file` contents are not read;
names coming only from an env file are reported as unverified.

## Evidence, abstention, and weights

The same contract as diagnosis applies: evidence decides, and
insufficient evidence abstains instead of guessing.

- A finding exists only when a field was read from both sides and
  differs, or an object was proven absent from a complete inventory.
- Secret/ConfigMap absence is only *proven* when the inventory is
  complete: always in `--live` mode, and in `--actual` mode only when
  you pass `--actual-includes-objects` to assert the snapshot includes
  the full Secret/ConfigMap list. Without that, the reference is
  listed as **unverified** — never silently treated as matching.
- Empty declared or actual input, duplicate workload identity, or a
  report whose only open items are unverified checks ends in
  **abstained** (exit 2), with the reason stated.
- Each finding carries an `evidence_weight`: a rule weight (for
  example 0.95), never a percentage and never a measured probability.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No drift — or drift found but reported only (no `--fail-on-drift`). |
| 1 | Drift at medium or high severity with `--fail-on-drift` (CI gate), or an operational failure such as malformed input. The printed status distinguishes the two. Low-severity findings never gate. |
| 2 | Abstained: evidence insufficient to prove or rule out drift. |
| 64 | Usage error (bad flags, or neither/both of `--actual`/`--live`). |

## Scope limits (honest)

- Declared and actual must use the same workload kind: a declared
  Deployment is not matched against a live ReplicaSet or Pod.
- Helm charts, Kustomize overlays, and templating are not rendered;
  pass the rendered manifests (`helm template`, `kubectl kustomize`).
- Env values, Secret/ConfigMap values, labels/annotations (beyond
  identity), command/args, probes, affinity, and RBAC are not
  compared. This is a pre-deploy drift check, not a policy engine.
- In `--live` mode only the declared objects are fetched, so
  extra-workload detection covers snapshot mode only; Secret/ConfigMap
  key-level checks need a snapshot with key names (existence is
  verified live, keys are listed as unverified).
- A declared workload absent from the actual state is medium
  severity: it may be a legitimate first deploy.
