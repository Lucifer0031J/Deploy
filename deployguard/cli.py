"""Command-line interface for YSP DeployGuard."""

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __guideline_version__, __version__
from .config import load_exceptions, load_policy
from .models import ScanReport
from .reporter_html import write_html_report
from .reporter_json import write_findings_csv, write_hashes_csv, write_json_report
from .scanner import DeploymentScanner


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deploy_guard",
        description="YSP DeployGuard — Production Deployment Package Security Scanner (YSP Guidelines v1.0)",
    )
    parser.add_argument("--version", action="version", version=f"YSP DeployGuard v{__version__}")

    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Scan a deployment context folder, patch folder, WAR, ZIP, TAR, or JAR")
    scan_p.add_argument("target", help="Path to directory or archive to scan")
    scan_p.add_argument("--app", default="CustomerOne", help="Application name (default: CustomerOne)")
    scan_p.add_argument("--ref", default="REL-UNSPECIFIED", help="Deployment/release reference (e.g. REL-2026-123)")
    scan_p.add_argument("--env", default="Production", help="Target environment (default: Production)")
    scan_p.add_argument("--reviewer", default="", help="Name of Release/AMS engineer running the scan")
    scan_p.add_argument(
        "--mode",
        choices=["auto", "webapp", "patch", "config"],
        default="auto",
        help="Scan mode: auto (default), webapp, patch, or config",
    )
    scan_p.add_argument(
        "--profile",
        choices=["standard-web", "strict-ciso"],
        default="standard-web",
        help="Built-in policy profile: standard-web (core + images) or strict-ciso (only .html/.js/.css/.jsp)",
    )
    scan_p.add_argument("--policy", default=None, help="Path to custom policy JSON file (overrides --profile)")
    scan_p.add_argument("--exceptions", default=None, help="Path to approved exceptions JSON file")
    scan_p.add_argument("--manifest", default=None, help="Path to Delivery Team SHA-256 manifest file")
    scan_p.add_argument("--baseline", default=None, help="Path to current production context directory for config diff")
    scan_p.add_argument(
        "--first-party-jar",
        action="append",
        default=[],
        help="Additional glob pattern(s) identifying first-party editable JARs (repeatable)",
    )
    scan_p.add_argument("--no-jars", action="store_true", help="Skip inspecting inside JAR files")
    scan_p.add_argument("--out-dir", default="reports", help="Output directory for generated reports (default: reports)")
    scan_p.add_argument("--html", default=None, help="Explicit output path for HTML report")
    scan_p.add_argument("--json", default=None, help="Explicit output path for JSON report")
    scan_p.add_argument("--csv", action="store_true", help="Also emit standalone Findings CSV and Hashes CSV files")

    return parser


def _print_console_summary(report: ScanReport, out_files: List[str]) -> None:
    s = report.summary
    bar = "=" * 72
    print(f"\n{bar}")
    print(f"  YSP DeployGuard v{report.tool_version}  |  {__guideline_version__}")
    print(bar)
    print(f"  Application   : {report.app_name}  ({report.deployment_ref})")
    print(f"  Target        : {report.target_path}")
    print(f"  Policy / Mode : {report.policy_name}  [{report.mode.upper()}]")
    print(f"  Score / Grade : {s.score}/100  (Grade {s.grade})")
    print(f"  DECISION      : >>> {s.decision} <<<")
    print(f"  Reason        : {s.decision_reason}")
    print("-" * 72)
    print(
        f"  Files         : {s.total_files_discovered} total | "
        f"{s.files_scanned_content} text-scanned | {s.files_scanned_metadata_only} metadata-only | "
        f"{s.files_not_scanned} not content-scanned"
    )
    print(
        f"  Public Files  : {s.public_files_total} total | "
        f"{s.public_files_allowed_core + s.public_files_allowed_asset} allowed | "
        f"{s.public_files_flagged} flagged (not whitelisted)"
    )
    print(
        f"  JARs          : {s.jars_total} total "
        f"({s.jars_first_party} first-party, {s.jars_third_party} third-party) | "
        f"{s.jar_entries_inspected} entries inspected"
    )
    print(
        f"  Findings      : {s.active_findings} active ({s.suppressed_findings} suppressed) | "
        f"Editable: {s.editable_fail_findings} FAIL, {s.editable_review_findings} REVIEW | "
        f"3rd-Party JAR: {s.third_party_jar_findings} REVIEW"
    )
    print(
        f"  Severity      : CRITICAL={s.severity_counts.get('CRITICAL', 0)}  "
        f"HIGH={s.severity_counts.get('HIGH', 0)}  "
        f"MEDIUM={s.severity_counts.get('MEDIUM', 0)}  "
        f"LOW={s.severity_counts.get('LOW', 0)}"
    )
    if s.manifest_status != "Not Provided":
        print(
            f"  Manifest      : {s.manifest_status} "
            f"(matched={s.manifest_matched}, mismatched={s.manifest_mismatched}, missing={s.manifest_missing})"
        )
    print("-" * 72)
    print("  Category Scorecard:")
    for c in report.categories:
        print(f"    [{c.status:<12}] {c.score:>3}/100  {c.name} ({c.total_findings} finding(s))")
    print("-" * 72)
    print("  Reports Generated:")
    for f in out_files:
        print(f"    - {f}")
    print(f"{bar}\n")


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in value).strip("_") or "report"


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        parser.print_help()
        return 3

    try:
        policy = load_policy(policy_path=args.policy, profile=args.profile)
        if args.first_party_jar:
            policy.first_party_jar_patterns.extend(args.first_party_jar)
        if args.no_jars:
            policy.inspect_jars = False

        exceptions, expired = load_exceptions(args.exceptions)

        scanner = DeploymentScanner(
            policy=policy,
            exceptions=exceptions,
            expired_exceptions=expired,
            mode=args.mode,
            app_name=args.app,
            deployment_ref=args.ref,
            environment=args.env,
            reviewer=args.reviewer,
            manifest_path=args.manifest,
            baseline_path=args.baseline,
        )
        report = scanner.scan(args.target)

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        base_name = f"deployguard_{_slug(args.app)}_{_slug(args.ref)}"

        html_path = args.html or str(out_dir / f"{base_name}.html")
        json_path = args.json or str(out_dir / f"{base_name}.json")

        written = [
            str(write_html_report(report, html_path).resolve()),
            str(write_json_report(report, json_path).resolve()),
        ]
        if args.csv:
            written.append(str(write_findings_csv(report, str(out_dir / f"{base_name}_findings.csv")).resolve()))
            written.append(str(write_hashes_csv(report, str(out_dir / f"{base_name}_hashes.csv")).resolve()))

        _print_console_summary(report, written)

        if report.summary.decision == "READY TO DEPLOY":
            return 0
        if report.summary.decision == "NEEDS REVIEW":
            return 1
        return 2
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
