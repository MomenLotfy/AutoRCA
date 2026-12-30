"""Wave 5c: large-log prefilters must change nothing but speed.

Gated vs ungated equivalence is the contract: same redacted text,
same counts, same observations. Ungated = same rules with prefilter
stripped. Adversarial placement: secrets/fatal blocks at the END of
an 8 MiB benign log, unicode-fold secret, keyword-dense benign log.
"""
from __future__ import annotations

import dataclasses
import random
from pathlib import Path

from extractors.base import ExtractionContext, ObservationIdGenerator
from extractors.language_fatal_extractor import LanguageFatalDockerExtractor
from extractors.port_conflict_extractor import PortConflictDockerExtractor
from redaction.patterns import DEFAULT_RULES
from redaction.redactor import Redactor

REPO_ROOT = Path(__file__).resolve().parents[1]
CAP = 8 * 1024 * 1024

GATED = Redactor()
UNGATED = Redactor(rules=[
    dataclasses.replace(rule, prefilter=(), prefilter_case_insensitive=False)
    for rule in DEFAULT_RULES
])

PLANTED = {
    "url_credentials": "postgres://svc:Sup3rSecret99@db.internal/app",
    "authorization_header": "Authorization: Bearer abc123def456ghi789",
    "bearer_token": "retry with Bearer abc123def456ghi789 now",
    "basic_token": "Basic dXNlcjpwYXNz1234==",
    "jwt": ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "signaturepart123"),
    "aws_access_key_id": "key AKIAIOSFODNN7EXAMPLE here",
    "aws_secret_access_key": (
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    ),
    "github_token": "ghp_" + "A1b2C3d4" * 5,
    "api_key": "sk-" + "A1b2C3d4" * 4,
    "secret_assignment": "DB_PASSWORD=Sup3rSecret99",
}


def _benign_log(size=CAP):
    lines, total, seq = [], 0, 0
    while total < size:
        line = (f"2026-01-01T00:00:00Z INFO worker heartbeat "
                f"seq={seq:08d} status=ok\n")
        lines.append(line)
        total += len(line)
        seq += 1
    return "".join(lines)[:size]


def _assert_equivalent(text):
    gated = GATED.redact(text)
    ungated = UNGATED.redact(text)
    assert gated.text == ungated.text
    assert dict(gated.counts) == dict(ungated.counts)
    return gated


def _extract(extractor, text):
    context = ExtractionContext(
        analysis_id="perf-test", raw_content=text,
        id_generator=ObservationIdGenerator(),
    )
    return extractor.extract(context)


NODE_FATAL = (
    "Error: Cannot find module 'left-pad'\n"
    "    at Function.Module._resolveFilename (node:internal/modules/cjs/loader:1000:15)\n"
    "    at Function.executeUserEntryPoint [as runMain] (node:internal/modules/run_main:164:12)\n"
    "  code: 'MODULE_NOT_FOUND',\n"
    "Node.js v22.24.0\n"
)


def test_each_rule_planted_secret_still_redacted():
    for name, sample in PLANTED.items():
        report = _assert_equivalent(sample)
        assert report.counts.get(name, 0) >= 1, name


def test_each_rule_secret_at_end_of_large_log():
    benign = _benign_log(1024 * 1024)
    for name, sample in PLANTED.items():
        text = benign + "\n" + sample + "\n"
        report = _assert_equivalent(text)
        assert report.counts.get(name, 0) >= 1, name
        assert "Sup3rSecret99" not in report.text
        assert "abc123def456ghi789" not in report.text


def test_benign_8mib_unchanged_and_idempotent():
    benign = _benign_log()
    report = _assert_equivalent(benign)
    assert report.text == benign
    assert report.total == 0
    assert GATED.redact(report.text).text == benign


def test_unicode_fold_secret_still_redacted():
    report = _assert_equivalent("paſſword=Sup3rSecret99")
    assert "Sup3rSecret99" not in report.text
    assert report.counts.get("secret_assignment", 0) == 1


def test_keyword_dense_benign_equivalent():
    text = ("token=shortvalue\n"
            "api_key=shortvalue\n") * 2000
    _assert_equivalent(text)


def test_custom_rule_without_prefilter_always_runs():
    import re
    from redaction.patterns import RedactionRule
    rule = RedactionRule(
        name="custom", token="[REDACTED:CUSTOM]",
        pattern=re.compile(r"zzsecretzz"),
    )
    report = Redactor(rules=[rule]).redact("a zzsecretzz b")
    assert report.text == "a [REDACTED:CUSTOM] b"


def test_equivalence_fuzzish_samples():
    fragments = [
        "INFO heartbeat ok", "token=abc123def456", "Bearer abc123def456",
        "password=Sup3rSecret99", "eyJhbGciOiJIUzI1NiJ9",
        "AKIAIOSFODNN7EXAMPLE", "ghp_" + "x" * 30, "sk-" + "y" * 30,
        "postgres://u:p4ssw0rd99@h/db", "Authorization: Basic abc123==",
        "plain line", "api_key=abc123def456", "ſecret=Sup3rSecret99",
        "xoxb-1234567890-abcdefghij", "SG." + "a" * 20 + "." + "b" * 20,
    ]
    rng = random.Random(20261230)
    for _ in range(200):
        text = "\n".join(rng.choice(fragments) for _ in range(rng.randint(1, 12)))
        _assert_equivalent(text)


def test_corpus_sources_redaction_equivalent():
    incidents = REPO_ROOT / "evaluation" / "corpus" / "incidents"
    checked = 0
    for path in sorted(incidents.glob("*/*")):
        if path.is_file():
            _assert_equivalent(path.read_text(encoding="utf-8", errors="replace"))
            checked += 1
    assert checked > 63


def test_fatal_block_at_end_of_8mib():
    text = _benign_log() + "\n" + NODE_FATAL
    observations = _extract(LanguageFatalDockerExtractor(), text)
    assert len(observations) == 1
    assert observations[0].kind == "module_not_found_error"
    assert observations[0].data["module"] == "left-pad"
    assert observations[0].location.line > 100000


def test_handled_fatal_mid_log_still_abstains():
    text = NODE_FATAL + _benign_log(1024 * 1024)
    assert _extract(LanguageFatalDockerExtractor(), text) == []
    two = _benign_log(1024 * 1024) + "\n" + NODE_FATAL + NODE_FATAL
    observations = _extract(LanguageFatalDockerExtractor(), two)
    assert len(observations) == 1


def test_go_log_fatal_at_end_of_huge_log():
    text = (_benign_log(2 * 1024 * 1024)
            + "\n2026/01/01 00:00:01 missing required environment "
              "variable: DATABASE_URL\n")
    observations = _extract(LanguageFatalDockerExtractor(), text)
    assert len(observations) == 1
    assert observations[0].kind == "key_error"
    assert observations[0].data["variable"] == "DATABASE_URL"


def test_eaddrinuse_and_recovery_at_end_of_huge_log():
    conflict = ("Error: listen EADDRINUSE: address already in use "
                "0.0.0.0:8080\n")
    text = _benign_log(2 * 1024 * 1024) + "\n" + conflict
    observations = _extract(PortConflictDockerExtractor(), text)
    kinds = [o.kind for o in observations]
    assert kinds == ["address_in_use_error"]
    assert observations[0].data["port"] == 8080

    recovered = text + "server listening on 9090\n"
    observations = _extract(PortConflictDockerExtractor(), recovered)
    kinds = [o.kind for o in observations]
    assert kinds == ["address_in_use_error", "port_conflict_recovery"]
    recovery = observations[1]
    assert recovery.data["port"] == 8080
    assert recovery.data["recovered_port"] == 9090


def test_benign_huge_log_no_observations():
    text = _benign_log(2 * 1024 * 1024)
    assert _extract(LanguageFatalDockerExtractor(), text) == []
    assert _extract(PortConflictDockerExtractor(), text) == []


def test_secret_at_end_of_full_8mib_gated():
    text = _benign_log() + "\nDB_PASSWORD=Sup3rSecret99\n"
    report = GATED.redact(text)
    assert report.counts.get("secret_assignment", 0) == 1
    assert "Sup3rSecret99" not in report.text
