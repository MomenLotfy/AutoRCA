"""
cli/main.py
-----------------------------------------------------------------------------
واجهة تشغيل حقيقية فوق AnalysisPipeline — الاستخدام المتوقع:

    python3 -m cli.main analyze \
        --repo /path/to/real/project \
        --environment production \
        --commit <sha> \
        --traceback /path/to/real/traceback.txt \
        [--docker-log /path/to/docker_output.txt]

الفرق الجوهري عن demo_run.py: البيانات هنا بتيجي من مصادر حقيقية على
القرص (git diff فعلي من commit حقيقي، ملف traceback حقيقي) — مش نصوص
مكتوبة يدويًا داخل الكود. لو مفيش أي مصدر اتحدد، الأداة بترفض تشتغل
(Fail Fast) بدل ما تنتج نتيجة فاضية بصمت.

نطاق محدود بوضوح: هذا CLI بيتعامل مع repository محلي وملفات محلية فقط.
الاتصال الحي بـ GitHub Actions API / Docker daemon / Kubernetes غير
متاح هنا ومسجّل في docs/TECHNICAL_DEBT.md كخطوة تالية.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

from access import AccessDenied, AccessPolicy, ResourceTooLarge
from access.platform import ensure_supported_platform
from engine.deadline import Cancelled, Deadline, DeadlineExceeded

LOG = logging.getLogger("autorca.cli")
from access import PlatformUnsupported
from collectors.file_collector import FileCollector, FileCollectorError
from collectors.git_collector import (
    GitCollector,
    GitCollectorError,
    GitRefValidationError,
    validate_commit_ref,
)
from pipeline import AnalysisPipeline, PipelineInput
from redaction import install_log_filter, redact_text
from rca_request.rca_request_builder import RCARequestBuilder, RepositoryContext
from reporting.fix_suggestion import add_bundle_fix_suggestions
from reporting.incident_report_renderer import IncidentReportRenderer
from reporting.json_report import build_json_report
from llm import LLMAnalysisService, LLMClientError, OpenAICompatibleLLMClient
from version import __version__

PROJECT_ROOT = Path(__file__).resolve().parents[1]

VERSION = __version__

# نفس سقوف المواصفات (§٣.٤): 8 MB افتراضيًا، و64 MB سقف صلب.
DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES_CEILING = 64 * 1024 * 1024
REQUEST_BUDGET_SECONDS = 120.0
LLM_TIMEOUT_SECONDS = 60.0
DEFAULT_RULES_CONFIG = PROJECT_ROOT / "rules" / "rules.config.json"
DEFAULT_TAXONOMY = PROJECT_ROOT / "taxonomy" / "taxonomy.yaml"


class CLIError(RuntimeError):
    pass


def _print_error(message: str) -> None:
    """
    رسالة خطأ على stderr بعد تنقية مركزية.

    نفس محرك التنقية اللي بيستخدمه web_app — مش نسخة أضعف للـCLI، عشان أي
    سر جاي في نص استثناء (حتى لو متسلسل) ما يوصلش للطرفية أو للسجلات.
    """
    print(redact_text(message), file=sys.stderr)


# 64 = bad command line, so a pipeline never confuses it with 2 = abstained.
EXIT_USAGE = 64


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {redact_text(message)}\n")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="autorca")
    parser.add_argument(
        "--version",
        action="version",
        version=f"autorca {VERSION}",
        help="Print the version and exit.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="Analyze a real incident from local sources.")
    analyze.add_argument("--repo", required=True, help="Path to a local git repository.")
    analyze.add_argument(
        "--allow-root",
        action="append",
        default=None,
        metavar="PATH",
        dest="allow_roots",
        help=(
            "A directory the tool may read from. Repeatable. Defaults to --repo only; "
            "nothing else is readable unless it is listed here."
        ),
    )
    analyze.add_argument(
        "--max-file-bytes",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Largest file read, in bytes (default: AUTORCA_MAX_FILE_BYTES or 8 MB; "
            "hard ceiling 64 MB)."
        ),
    )
    analyze.add_argument(
        "--print-roots",
        action="store_true",
        help="Print the allowed roots for this command and exit.",
    )
    analyze.add_argument("--environment", required=True, choices=["local", "staging", "production"])
    analyze.add_argument("--commit", default=None, help="Commit SHA to diff (defaults to last commit).")
    analyze.add_argument("--traceback", default=None, help="Path to a real traceback/log file.")
    analyze.add_argument("--docker-log", default=None, help="Path to a real docker output file.")
    analyze.add_argument("--docker-events", default=None, help="Output of: docker events --format '{{json .}}'.")
    analyze.add_argument("--kernel-log", default=None, help="Output of: journalctl -k -o short-unix.")
    analyze.add_argument("--k8s-pod", default=None, help="Output of: kubectl get pod NAME -o json.")
    analyze.add_argument("--k8s-events", default=None, help="Output of: kubectl get events -o json.")
    analyze.add_argument("--ci-log", default=None, help="Path to a real CI log file.")
    analyze.add_argument("--test-output", default=None, help="Path to a real pytest output file.")
    analyze.add_argument("--bundle", default=None, help="Path to a cross-service evidence bundle JSON (ADR 0018). Mutually exclusive with single-incident sources.")
    analyze.add_argument("--full-name", default=None, help="Repository full name, e.g. org/repo.")
    analyze.add_argument("--no-diff", action="store_true", help="Skip collecting a git diff entirely.")
    analyze.add_argument("--format", choices=["text", "json"], default="text", help="Report format.")
    analyze.add_argument("--suggest-fix", action="store_true",
                         help="Include patch-like fix guidance with placeholder values only; never applied automatically.")
    analyze.add_argument("--resolution", default=None, metavar="TEXT",
                         help="Resolution note stored with this incident in opt-in incident memory (AUTORCA_MEMORY_DIR); redacted before storage.")
    report = subparsers.add_parser(
        "report", help="Aggregate opt-in diagnosis metrics.")
    report.add_argument("--days", type=int, default=None,
                        help="Only include the last N days.")
    report.add_argument("--baseline-minutes", type=float, default=None,
                        help="Owner baseline minutes per diagnosis; "
                             "enables the labeled time-saved estimate.")
    report.add_argument("--format", choices=["text", "json", "markdown"],
                        default="text", help="Report format.")
    remember = subparsers.add_parser(
        "remember",
        help="Attach a resolution note to the most recent incident "
             "in opt-in incident memory.")
    remember.add_argument("--resolution", required=True, metavar="TEXT",
                          help="What fixed it; redacted before storage.")
    remember.add_argument("--failure-type", default=None, metavar="FTnnn",
                          help="Attach to the most recent incident of "
                               "this failure type instead.")
    analyze.add_argument(
        "--llm",
        action="store_true",
        help="Generate and validate a real LLM explanation; requires LLM environment variables.",
    )

    return parser


def _max_file_bytes(args: argparse.Namespace, env: dict | None = None) -> int:
    """
    ترتيب سقف الحجم: `--max-file-bytes` ثم `AUTORCA_MAX_FILE_BYTES` ثم 8 MB.
    السقف الصلب 64 MB — قيمة أكبر بترفض، مش بتتقص.
    """
    env = dict(os.environ if env is None else env)
    explicit = getattr(args, "max_file_bytes", None)
    if explicit is not None:
        value, source = explicit, "--max-file-bytes"
    else:
        raw = (env.get("AUTORCA_MAX_FILE_BYTES") or "").strip()
        if not raw:
            return DEFAULT_MAX_FILE_BYTES
        try:
            value = int(raw)
        except ValueError:
            raise CLIError(
                "AUTORCA_MAX_FILE_BYTES must be a whole number of bytes."
            ) from None
        source = "AUTORCA_MAX_FILE_BYTES"
    if value < 1 or value > MAX_FILE_BYTES_CEILING:
        raise CLIError(
            f"{source} must be between 1 and {MAX_FILE_BYTES_CEILING} bytes, got {value}."
        )
    return value


def build_policy(args: argparse.Namespace, env: dict | None = None) -> AccessPolicy:
    """
    بيبني سياسة الوصول مرة واحدة. الجذور = `--allow-root` لو اتحدد، وإلا
    `--repo` نفسه. مفيش جذر مفتوح افتراضي، ومفيش fallback.
    """
    roots = list(getattr(args, "allow_roots", None) or [args.repo])
    try:
        return AccessPolicy.from_roots(roots, max_bytes=_max_file_bytes(args, env))
    except ValueError:
        raise CLIError(
            "Every allowed root (--repo or --allow-root) must be an existing directory."
        ) from None


def _read_source(policy: AccessPolicy, requested: str) -> str:
    """بيقرأ مصدرًا نصيًا من طبقة الوصول، وبيرجّع النص بس للمحرك."""
    authorized = policy.open_text(requested)
    try:
        return FileCollector.collect(authorized)
    finally:
        os.close(authorized.fd)


def collect_sources(args: argparse.Namespace, git_collector: GitCollector, policy: AccessPolicy) -> dict:
    sources: dict = {}

    if not args.no_diff:
        try:
            sources["git_diff"] = git_collector.collect_diff(commit=args.commit)
        except GitRefValidationError as e:
            # مدخل غير صالح مش "تحذير ونتخطى" — لازم يفشل بخطأ واضح.
            raise CLIError(f"قيمة --commit غير صالحة: {e}") from e
        except GitCollectorError as e:
            _print_error(f"[warn] git diff collection skipped: {e}")

    if args.traceback:
        sources["traceback"] = _read_source(policy, args.traceback)
    if args.docker_log:
        sources["docker_output"] = _read_source(policy, args.docker_log)
    if args.docker_events:
        sources["docker_events"] = _read_source(policy, args.docker_events)
    if args.kernel_log:
        sources["kernel_log"] = _read_source(policy, args.kernel_log)
    if args.k8s_pod:
        sources["k8s_pod"] = _read_source(policy, args.k8s_pod)
    if args.k8s_events:
        sources["k8s_events"] = _read_source(policy, args.k8s_events)
    if args.ci_log:
        sources["ci_log"] = _read_source(policy, args.ci_log)
    if args.test_output:
        sources["test_output"] = _read_source(policy, args.test_output)

    if not sources:
        raise CLIError(
            "No incident data collected. Provide at least one of --traceback, "
            "--docker-log, --ci-log, --test-output, or allow git diff collection "
            "(do not pass --no-diff)."
        )

    return sources


def run_analyze(args: argparse.Namespace) -> int:
    # One budget for the whole request, created before any work is done.
    deadline = Deadline.start(REQUEST_BUDGET_SECONDS)

    if args.commit is not None:
        try:
            args.commit = validate_commit_ref(args.commit)
        except GitRefValidationError as e:
            _print_error(f"[error] قيمة --commit غير صالحة: {e}")
            return 1

    try:
        policy = build_policy(args)
    except CLIError as e:
        _print_error(f"[error] {e}")
        return 1

    with policy:
        roots = policy.roots()
        if getattr(args, "print_roots", False):
            for root in roots:
                print(root)
            return 0

        # سطر بدء التشغيل: الجذور والسقف ظاهرين قبل أي قراءة، وبنفس قناة
        # الخطأ الوحيدة (فكل ما يظهر للمستخدم بيمر على التنقية المركزية).
        _print_error(f"[info] allowed roots: {', '.join(roots)}")
        _print_error(f"[info] max file bytes: {_max_file_bytes(args)}")

        try:
            repo_dir = policy.open_dir(args.repo)
        except AccessDenied as e:
            _print_error(f"[error] {e}")
            return 1
        # الـfd بتاع دليل المستودع بيتقفل في كل المسارات — نجاح أو فشل.
        try:
            try:
                git_collector = GitCollector(repo_dir)
            except GitCollectorError as e:
                _print_error(f"[error] {e}")
                return 1

            if getattr(args, "bundle", None):
                from evidence.bundle import BundleError, correlate_bundle, parse_bundle
                try:
                    bundle = parse_bundle(_read_source(policy, args.bundle))
                except (BundleError, AccessDenied, ResourceTooLarge) as e:
                    _print_error(f"[error] {e}")
                    return 1
                pipeline = AnalysisPipeline.from_config_files(
                    rules_config_path=DEFAULT_RULES_CONFIG,
                    taxonomy_path=DEFAULT_TAXONOMY,
                )
                started = time.perf_counter()
                try:
                    results = {
                        name: pipeline.run(
                            PipelineInput(
                                analysis_id=f"AR{_timestamp_id()}-{name}",
                                sources=svc.sources),
                            deadline=deadline)
                        for name, svc in bundle.services.items()
                    }
                    report = correlate_bundle(bundle, results)
                except Exception:
                    _record_bundle_metrics(
                        args, bundle, None,
                        (time.perf_counter() - started) * 1000)
                    raise
                _record_bundle_metrics(
                    args, bundle, report,
                    (time.perf_counter() - started) * 1000)
                report["timestamp_assumption"] = (
                    "failure_at values share one cluster/clock domain")
                add_bundle_fix_suggestions(
                    report, results, include_patch=args.suggest_fix)
                if args.format == "json":
                    print(json.dumps(report, ensure_ascii=False, indent=2))
                else:
                    for name, svc in report["services"].items():
                        print(f"{name}: {svc['status']} {svc['label'] or ''}".rstrip())
                    for corr in report["correlations"]:
                        print(f"{corr['caller']} -> {corr['upstream']}: "
                              f"{corr['verdict']} ({corr['reason']})")
                    if report["root_cause"]:
                        print(f"Root cause: {report['root_cause']['service']} "
                              f"{report['root_cause']['label']}")
                    for name, svc in report["services"].items():
                        suggestion = svc.get("fix_suggestion")
                        if not suggestion:
                            continue
                        print(f"Fix suggestion for {name} "
                              "(approve before applying):")
                        for index, step in enumerate(suggestion["steps"], 1):
                            print(f"  {index}. {step}")
                        if suggestion.get("patch_guidance"):
                            print("  Patch-like guidance "
                                  "(placeholder values only):")
                            for line in suggestion["patch_guidance"].splitlines():
                                print(f"    {line}")
                        print(f"  {suggestion['note']}")
                return 0 if report["root_cause"] else 2

            try:
                sources = collect_sources(args, git_collector, policy)
            except (CLIError, FileCollectorError) as e:
                _print_error(f"[error] {e}")
                return 1
            except (AccessDenied, ResourceTooLarge) as e:
                # رسالة موحدة واحدة: مفيش مسار ولا errno ولا فرق بين الأسباب.
                _print_error(f"[error] {e}")
                return 1

            try:
                commit_sha = args.commit or git_collector.resolve_commit_sha(deadline=deadline)
            except GitCollectorError:
                commit_sha = None
            try:
                branch = git_collector.resolve_branch(deadline=deadline)
            except GitCollectorError:
                branch = "unknown"

            pipeline = AnalysisPipeline.from_config_files(
                rules_config_path=DEFAULT_RULES_CONFIG,
                taxonomy_path=DEFAULT_TAXONOMY,
            )
            analysis_id = f"AR{_timestamp_id()}"
            started = time.perf_counter()
            result = pipeline.run(
                PipelineInput(analysis_id=analysis_id, sources=sources), deadline=deadline
            )
            _record_metrics(args, result, sources,
                            (time.perf_counter() - started) * 1000)
            incident_memory = _record_incident_memory(args, result, sources)

            if args.llm:
                if not result.decision.diagnosed:
                    reason = result.decision.reason_code
                    _print_error(
                        f"[error] No root cause identified ({reason}); LLM was not called."
                    )
                    return result.decision.exit_code
                try:
                    builder = RCARequestBuilder(
                        rule_engine=pipeline._rule_engine,
                        scoring_engine=pipeline._scoring_engine,
                        taxonomy_index=pipeline._taxonomy_index,
                        rules_config=pipeline._rules_config,
                    )
                    request = builder.build(
                        analysis_id=result.analysis_id,
                        selected=result.selected,
                        all_hypotheses=result.hypotheses,
                        evidence_list=result.evidence_list,
                        repository_context=RepositoryContext(
                            full_name=args.full_name or Path(args.repo).name,
                            branch=branch,
                            commit_sha=commit_sha or "unknown",
                            environment=args.environment,
                        ),
                        diff_source=sources.get("git_diff"),
                        log_source=(
                            sources.get("traceback")
                            or sources.get("ci_log")
                            or sources.get("docker_output")
                            or sources.get("kernel_log")
                            or sources.get("k8s_pod")
                        ),
                    )
                    final_rca = LLMAnalysisService(
                        OpenAICompatibleLLMClient(
                            timeout_seconds=deadline.timeout_for(
                                "llm", LLM_TIMEOUT_SECONDS
                            )
                        )
                    ).generate_validated(request)
                except DeadlineExceeded:
                    _print_error(
                        "[error] The analysis exceeded its time budget during the LLM step."
                    )
                    return 1
                except LLMClientError as e:
                    _print_error(f"[error] {e}")
                    return 1
                except Exception as e:
                    _print_error(f"[error] LLM result rejected by FinalRCAValidator: {e}")
                    return 1
                print(json.dumps(final_rca, ensure_ascii=False, indent=2))
                return 0

            confidence = None
            if result.selected:
                confidence = pipeline.compute_confidence(result.selected.score)

            if args.format == "json":
                document = build_json_report(
                    result, confidence, pipeline._taxonomy_index, pipeline._rules_config.fix_hints,
                    suggest_fix_patch=args.suggest_fix,
                    incident_memory=incident_memory,
                )
                print(json.dumps(document, ensure_ascii=False, indent=2))
                return result.decision.exit_code

            renderer = IncidentReportRenderer(fix_hints=pipeline._rules_config.fix_hints)
            severity = None
            if result.selected:
                severity = pipeline._taxonomy_index[result.selected.failure_type_id]["default_severity"]
            report = renderer.render(
                result, commit_sha=commit_sha, confidence=confidence, severity=severity,
                suggest_fix_patch=args.suggest_fix,
                incident_memory=incident_memory,
            )

            print(report)
            return result.decision.exit_code
        finally:
            os.close(repo_dir.fd)

def _try_record_metrics(outcome, failure_type_id, source_kinds,
                        environment, duration_ms) -> None:
    """Opt-in metrics; a metrics failure never masks the diagnosis."""
    from reporting.metrics import MetricsError, record_analysis
    try:
        record_analysis(
            outcome=outcome,
            duration_ms=duration_ms,
            failure_type_id=failure_type_id,
            source_kinds=source_kinds,
            environment=environment,
        )
    except MetricsError as e:  # messages are path-free by construction
        _print_error(f"[warning] metrics not recorded: {e}")
    except Exception as e:  # noqa: BLE001 - diagnosis/exit code must survive
        _print_error(
            f"[warning] metrics not recorded ({type(e).__name__})")


def _record_metrics(args, result, sources, duration_ms) -> None:
    from reporting.metrics import outcome_for_status
    _try_record_metrics(
        outcome=outcome_for_status(result.decision.status),
        failure_type_id=(result.selected.failure_type_id
                         if result.selected else None),
        source_kinds=list(sources),
        environment=args.environment,
        duration_ms=duration_ms,
    )


def _record_bundle_metrics(args, bundle, report, duration_ms) -> None:
    """One aggregate record per bundle invocation (metrics wave 2).

    A bundle is one incident: per-service records would inflate the
    report by bundle size, and service names are never stored anyway.
    Outcome mirrors the exit code (root cause = diagnosed, else
    abstained); report=None means the analysis raised: failed.
    """
    kinds = {"bundle"}
    for svc in bundle.services.values():
        kinds.update(svc.sources)
    root = report.get("root_cause") if report else None
    if report is None:
        outcome, failure_type_id = "failed", None
    elif root:
        outcome, failure_type_id = "diagnosed", root.get("failure_type")
    else:
        outcome, failure_type_id = "abstained", None
    _try_record_metrics(
        outcome=outcome,
        failure_type_id=failure_type_id,
        source_kinds=sorted(kinds),
        environment=args.environment,
        duration_ms=duration_ms,
    )


def _record_incident_memory(args, result, sources):
    """Opt-in incident memory; failure warns, never masks diagnosis."""
    from reporting.incident_memory import MemoryError, record_and_match
    try:
        return record_and_match(
            result, source_kinds=list(sources),
            environment=args.environment,
            resolution=getattr(args, "resolution", None))
    except MemoryError as e:  # messages are path-free by construction
        _print_error(f"[warning] incident memory not recorded: {e}")
    except Exception as e:  # noqa: BLE001 - diagnosis/exit code must survive
        _print_error(
            f"[warning] incident memory not recorded ({type(e).__name__})")
    return None


def run_remember(args: argparse.Namespace) -> int:
    from reporting.incident_memory import MemoryError, remember_resolution
    try:
        record = remember_resolution(
            args.resolution, failure_type_id=args.failure_type)
    except MemoryError as e:
        _print_error(f"[error] {e}")
        return 1
    names = ", ".join(record["evidence_names"]) or "no key names"
    print(f"Resolution recorded for {record['failure_type_id']} "
          f"({names}, {record['ts'][:10]}).")
    return 0


def run_report(args: argparse.Namespace) -> int:
    from reporting.metrics import (
        MetricsError, MetricsStore, aggregate, baseline_minutes_from_env,
        metrics_dir_from_env, render_report,
    )
    try:
        directory = metrics_dir_from_env()
        if directory is None:
            _print_error("[error] metrics are off: set AUTORCA_METRICS_DIR "
                         "to an absolute directory to record analyses.")
            return 1
        if args.days is not None and args.days <= 0:
            _print_error("[error] --days must be positive.")
            return 64
        baseline = args.baseline_minutes
        if baseline is None:
            baseline = baseline_minutes_from_env()
        records = MetricsStore(directory).list_records()
        report = aggregate(records, days=args.days,
                           baseline_minutes=baseline)
    except MetricsError as e:
        _print_error(f"[error] {e}")
        return 1
    print(render_report(report, args.format))
    return 0


def _timestamp_id() -> str:
    import datetime as dt
    now = dt.datetime.now(dt.timezone.utc)
    return now.strftime("%Y%m%d-%H%M%S")


def main(argv=None) -> int:
    install_log_filter()
    parser = build_arg_parser()
    # --help و --version بيخرجوا جوه parse_args، فالنظام غير المدعوم لسه
    # بيقدر يطبعهم. الرفض بيحصل بعد كده، قبل أي قراءة إعداد أو فتح ملف.
    args = parser.parse_args(argv)

    try:
        ensure_supported_platform()
    except PlatformUnsupported as exc:
        _print_error(f"[error] {exc}")
        # 3 = unsupported platform, منفصل عن 2 = امتناع وعن 1 = فشل تحليل.
        return 3

    if args.command == "report":
        return run_report(args)

    if args.command == "remember":
        return run_remember(args)

    if args.command == "analyze":
        try:
            return run_analyze(args)
        except DeadlineExceeded:
            # Budget exhausted before the deterministic decision existed.
            _print_error("[error] The analysis exceeded its time budget.")
            return 1
        except Cancelled:
            _print_error("[error] The analysis was cancelled.")
            return 1
        except KeyboardInterrupt:
            _print_error("[error] Interrupted.")
            return 130
        except Exception as exc:  # noqa: BLE001 - the outer boundary of the CLI
            # Full detail (type + traceback) goes to the filtered log only;
            # the user gets one redacted line, never a traceback or a path.
            LOG.exception("cli analysis failed: %s", type(exc).__name__)
            _print_error(f"[error] Analysis failed ({type(exc).__name__}).")
            return 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
