# Evidence Standards and Abstention

Rule of the house: recordings first, diagnosis code second; the
recorded shape wins over the assumed shape. Every type below was
implemented against real recorded evidence, with positive and
negative tests.

| Type | Diagnosis | Evidence standard (summary) | Abstains when |
|---|---|---|---|
| FT001 | Missing env var | Explicit fatal message naming the variable, tail of log, crashed-pod proof for container logs | Ambiguous crash, handled/default continuation, mere mention |
| FT002 | Missing dependency | ModuleNotFound / Cannot find module fatal tail + crash proof | Handled import, fallback present |
| FT003 | Port conflict | EADDRINUSE / address-in-use fatal shape | Recovery evidence after it (contradiction) |
| FT004 | Import error | cannot import name X from Y with resolved absolute path, tail, exactly one | Circular import, unknown location, two such lines |
| FT005 | Docker build failure | Final failed-to-solve line (context path or step), no precise-cause marker | pip/apt/DNS/permission marker present (precise cause wins) |
| FT006 | Test failure | pytest summary tail, failed count equals distinct FAILED nodeids, no collection/setup errors | Passing, collection error, mixed error, truncated, inconsistent counts |
| FT007 | Health check / liveness | Probe failure evidence with pod state | Pod recovered, evidence stale |
| FT008 | Missing required input/secret | Actions tail: Input required and not supplied: NAME | Present-but-empty, echoed phrase in passing step |
| FT009 | Dependency unreachable | Connection refused fatal tail + crash proof | Handled retry that recovered |
| FT010 | Permission error | Permission denied fatal shape (Java needs exact suffix) | Handled permission fallback |
| FT011 | Container OOM | OOMKilled termination, optional kernel correlation same container id 0-5s | Kernel OOM for another container |
| FT012 | Image pull failure | Pod waiting reason ImagePullBackOff/ErrImagePull with events | Later successful pull |
| FT013 | Missing ConfigMap/Secret | Referenced object/key missing in pod events | Object created and pod started |
| FT014 | Bad command | Container cannot execute command, exact reason | Command fixed and running |
| FT015 | Unschedulable pod | FailedScheduling with reasons | Pod scheduled later |

## Abstention contract (ADR 0015)

Abstain reasons include: no matching evidence, insufficient
supporting evidence, proven context missing, conflicting evidence,
minimum score/gap not met, unsupported failure type, extraction
incomplete. Every abstention report states why not and the next
evidence to collect. False diagnosis rate on the corpus is zero and
is guarded by the evaluation gate; incorrect abstentions are
measured and published, not hidden.
