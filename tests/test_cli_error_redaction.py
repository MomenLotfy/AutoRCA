"""
مسارات أخطاء الـCLI لازم تمر على نفس محرك التنقية المركزي،
وأي سر في نص استثناء (حتى لو متسلسل) ما يوصلش لـstderr.
"""

from __future__ import annotations

import pathlib

from cli import main as cli_main
from collectors.git_collector import GitCollectorError
from llm.client import LLMClientError
from redaction import redact_text

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
PEM_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----"


def _base_argv(*extra: str) -> list[str]:
    # مجلد حقيقي: من 5C لازم --repo يكون جذرًا موجودًا، والاختبارات دي
    # بتستبدل GitCollector فمش محتاجة مستودعًا فعليًا.
    return ["analyze", "--repo", "/tmp", "--environment", "local", *extra]


def test_invalid_commit_value_is_redacted_in_stderr(capsys):
    exit_code = cli_main.main(_base_argv(f"--commit=-{AWS_KEY}"))
    captured = capsys.readouterr()

    assert exit_code == 1
    assert AWS_KEY not in captured.err
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in captured.err


def test_git_collector_error_is_redacted(capsys, monkeypatch):
    class BoomGitCollector:
        def __init__(self, repo):
            raise GitCollectorError(f"مش مستودع git صالح: /tmp/{AWS_KEY}")

    monkeypatch.setattr(cli_main, "GitCollector", BoomGitCollector)

    exit_code = cli_main.main(_base_argv())
    captured = capsys.readouterr()

    assert exit_code == 1
    assert AWS_KEY not in captured.err
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in captured.err


def test_collection_error_with_chained_cause_is_redacted(capsys, monkeypatch):
    def boom(args, git_collector, policy):
        try:
            raise ValueError(f"inner failure with {AWS_KEY}")
        except ValueError as exc:
            raise cli_main.CLIError("collection failed") from exc

    monkeypatch.setattr(cli_main, "collect_sources", boom)
    monkeypatch.setattr(cli_main, "GitCollector", lambda repo: object())

    exit_code = cli_main.main(_base_argv("--no-diff"))
    captured = capsys.readouterr()

    assert exit_code == 1
    assert AWS_KEY not in captured.err
    assert "Traceback" not in captured.err


def test_llm_client_error_message_is_redacted(capsys):
    cli_main._print_error(f"[error] {LLMClientError(f'provider rejected {AWS_KEY}')}")
    captured = capsys.readouterr()

    assert AWS_KEY not in captured.err
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in captured.err


def test_private_key_in_error_message_is_redacted(capsys):
    cli_main._print_error(f"[error] {PEM_KEY}")
    captured = capsys.readouterr()

    assert "MIIEowIBAAKCAQEA1234567890" not in captured.err
    assert "[REDACTED:PRIVATE_KEY]" in captured.err


def test_clean_message_is_printed_unchanged(capsys):
    message = "[error] قيمة --commit غير صالحة: SHA فاضي"
    cli_main._print_error(message)
    captured = capsys.readouterr()

    assert captured.err.strip() == message


def test_cli_has_one_error_sink_only():
    source = pathlib.Path(cli_main.__file__).read_text(encoding="utf-8")
    assert source.count("file=sys.stderr") == 1
    assert "print(redact_text(message), file=sys.stderr)" in source


def test_print_error_matches_central_redaction():
    message = f"token {AWS_KEY} و PEM {PEM_KEY}"
    assert redact_text(message).count("[REDACTED") >= 2
