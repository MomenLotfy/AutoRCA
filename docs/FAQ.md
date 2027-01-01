# FAQ

**Is the confidence a probability?** No. It is a rule weight,
labeled as such in text, JSON, and the web UI.

**Why did it abstain on my log?** The report states the reason and
the next evidence to collect. Common causes: log truncated before
the fatal tail, error was handled, two causes at equal weight, or
container log without crashed-pod proof.

**Does the LLM decide?** Never. It only explains a decision the
deterministic engine already made, and its output is validated.

**Are my secrets stored?** Evidence is redacted before extraction.
Web uploads are memory-only. History is opt-in, redacted summaries
only, last 200, 0600. Tokens are never logged.

**Which languages?** Python, Node, Java, Go fatal logs with pod
crash proof; pytest test output; Docker build output; GitHub
Actions CI shapes.

**GitLab/Jenkins?** Templates exist, untested on real runners.
Not claimed as proven.

**AWS, metrics, database sources?** Not implemented. They need real
access and a permission design first.

**Why no kubectl in the image?** Deliberate: the image analyzes
saved evidence; collection happens where cluster access already
exists. Web mode in the image is documented in RUNBOOK.md.

**Can I pin the image?** Yes: ghcr.io/momenlotfy/autorca:0.3.0,
and pin by digest in production (see RUNBOOK.md).

**What if evidence is huge?** Per-file cap 8 MiB default, 64 MiB
ceiling; large-log prefilters keep analysis fast without changing
semantics (PERFORMANCE.md).
