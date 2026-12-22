"""Category scorecard, UpGuard-style risk scoring, deployment decision, and 25-item YSP checklist."""

from collections import Counter
from typing import Dict, List, Tuple

from .config import Policy
from .models import (
    SEVERITY_ORDER,
    SEVERITY_PENALTIES,
    CategoryResult,
    ChecklistItem,
    Finding,
    ScanReport,
    ScanSummary,
)
from .rules import COMPLIANCE_MAP


CATEGORY_DEFINITIONS: List[Tuple[str, str, str, str, str]] = [
    (
        "ext_allowlist",
        "Allowed File Types in Public Folders",
        "Checks that public folders ONLY contain approved web files (.html, .js, .css, .jsp) and approved images. Anything else (PDF, TXT, ZIP, XML, etc.) is flagged.",
        "YSP Ch. 5",
        "ext_allowlist",
    ),
    (
        "backup_files",
        "Backup, Date-Named & Extra Files",
        "Looks for backup copies (.bak, .old, _backup, ~, .tmp), files with dates in the name, copy/final words, and unwanted files inside WEB-INF/META-INF.",
        "YSP Sec. 3.2, 4.4–4.5",
        "backup_files",
    ),
    (
        "secrets",
        "Passwords & API Keys in Our Files",
        "Checks our settings files and web pages for plain-text passwords, API keys, tokens, and login details.",
        "YSP Ch. 7 & Ch. 8",
        "secrets",
    ),
    (
        "hex32",
        "32-Character Hidden/Hex Values",
        "Checks if 32-character hex codes are really just plain passwords, reused in more than one place, or waiting for IT/KMU confirmation.",
        "YSP Sec. 7.3 & Ch. 8",
        "hex32",
    ),
    (
        "keys",
        "Private Keys & Certificates",
        "Makes sure private keys are stored only in approved .p12 or .jceks keystores inside safe folders — never .key/.der/.pem private keys or public folders.",
        "YSP Ch. 9",
        "keys",
    ),
    (
        "reports_pdf",
        "PDF & Report Files (JRXML/Jasper)",
        "Makes sure PDF files, .jrxml/.jasper report files, and jrxml folders are not kept in public folders where anyone can download them.",
        "YSP Ch. 10",
        "reports_pdf",
    ),
    (
        "config_redflags",
        "Risky Settings (Red Flags)",
        "Looks for unsafe Production settings like DEBUG logs, SQL logs, turned-off SSL checks, open admin pages (*), wildcard CORS, test users, or very long logins.",
        "YSP Ch. 6, Table 6-1",
        "config_redflags",
    ),
    (
        "client_side",
        "Browser Files Safety (JSP/JS/HTML/SVG)",
        "Checks for test/debug pages, comments with passwords in HTML/JSP, internal IP addresses, console logs showing tokens, renamed CSV files, and scripts inside SVG images.",
        "YSP Sec. 5.4–5.5",
        "client_side",
    ),
    (
        "runtime_paths",
        "Upload & Temp Folder Locations",
        "Checks that uploads, reports, logs, and temporary files are NOT saved inside public webapps folders.",
        "YSP Ch. 11",
        "runtime_paths",
    ),
    (
        "integrity",
        "Package Safety, Hidden Files & Links",
        "Checks SHA-256 checksums against the Delivery list, blocks unsafe ZIP paths and shortcut links, and flags hidden files like .git or .env.",
        "YSP Sec. 4.3 & 4.5",
        "integrity",
    ),
    (
        "third_party_jar",
        "Third-Party JAR Files (Read-Only)",
        "Looks inside vendor/library JAR files that our team cannot edit directly. Anything sensitive here is marked 'Needs Review' instead of auto-blocking.",
        "YSP Ch. 7 & Policy",
        "third_party_jar",
    ),
]


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _compute_category_score(findings: List[Finding], is_third_party: bool = False) -> int:
    penalty = 0
    for f in findings:
        if f.status == "SUPPRESSED" or f.status == "INFO":
            continue
        base = SEVERITY_PENALTIES.get(f.severity, 0)
        if is_third_party:
            # Advisory items in unmodifiable 3rd-party JARs reduce score moderately so they inform rather than wipe out posture
            penalty += max(2, base // 3)
        elif f.status == "NEEDS_REVIEW":
            penalty += max(2, base // 2)
        else:
            penalty += base
    return max(0, min(100, 100 - penalty))


def _sort_findings(findings: List[Finding]) -> List[Finding]:
    status_rank = {"FAIL": 3, "NEEDS_REVIEW": 2, "INFO": 1, "SUPPRESSED": 0}
    return sorted(
        findings,
        key=lambda f: (
            -status_rank.get(f.status, 0),
            -SEVERITY_ORDER.get(f.severity, 0),
            0 if f.editable else 1,
            f.file_path.lower(),
            f.line_number or 0,
        ),
    )


def _build_checklist(report: ScanReport, categories_by_key: Dict[str, CategoryResult]) -> List[ChecklistItem]:
    """Populate YSP Table 14-1: 25-item Mandatory Production Deployment Security Checklist."""
    active = report.findings

    def _by_items(*nos: int) -> List[Finding]:
        target = set(nos)
        return [f for f in active if any(n in target for n in f.checklist_items)]

    def _editable_status(hits: List[Finding], manual_if_clean: bool = False) -> Tuple[str, str]:
        ed_fail = [f for f in hits if f.status == "FAIL" and f.editable]
        ed_rev = [f for f in hits if f.status == "NEEDS_REVIEW" and f.editable]
        tp_hits = [f for f in hits if not f.editable]
        if ed_fail:
            refs = ", ".join(f.id for f in ed_fail[:5])
            return ("Fail", f"{len(ed_fail)} blocking finding(s): {refs}")
        if ed_rev:
            refs = ", ".join(f.id for f in ed_rev[:5])
            return ("Needs Review", f"{len(ed_rev)} item(s) require review: {refs}")
        if tp_hits:
            refs = ", ".join(f.id for f in tp_hits[:5])
            return ("Needs Review", f"{len(tp_hits)} third-party JAR item(s) to review: {refs}")
        if manual_if_clean:
            return ("Manual Verification", "Requires human/IT-KMU/post-deploy confirmation")
        return ("Pass", f"Clean ({report.summary.total_files_discovered} files inventoried)")

    # Convenience lookups
    has_hex = any("HEX32" in f.rule_id for f in active)
    has_keys = any(f.category == "keys" for f in active) or any(
        r.extension in (".p12", ".pfx", ".jceks", ".jks", ".key", ".der", ".pem")
        for r in report.file_records
    )

    items_spec = [
        (1, "Verify every file received from Delivery", "All files reviewed; inventory retained", _editable_status(_by_items(1))),
        (2, "Check .zip, .tar, .gz, .txt files in public folders", "None present", _editable_status(_by_items(2))),
        (3, "Check backup files (.bak, .old, _backup, ~, .orig)", "None present", _editable_status(_by_items(3))),
        (4, "Verify approved extensions in public folders", "Only whitelisted web/approved extensions", _editable_status(_by_items(4))),
        (5, "Check new or non-standard extensions", "CISO prior approval obtained", _editable_status(_by_items(5))),
        (6, "Review all configuration files", "All entries understood & clean", _editable_status(_by_items(6))),
        (7, "Check for clear-text passwords", "None present", _editable_status(_by_items(7))),
        (8, "Check for clear-text API keys", "None present", _editable_status(_by_items(8))),
        (9, "Verify sensitive configuration values", "Protected using approved mechanism", _editable_status(_by_items(9), manual_if_clean=True)),
        (
            10,
            "Verify 32-character hexadecimal values",
            "Correct format and approved encryption verified",
            _editable_status(_by_items(10)) if has_hex else ("N/A", "No 32-character hex values detected"),
        ),
        (
            11,
            "Verify private key formats",
            "Only .p12 or .jceks",
            _editable_status(_by_items(11)) if has_keys else ("N/A", "No private keys/keystores in package"),
        ),
        (
            12,
            "Verify private key locations",
            "Protected; not publicly accessible",
            _editable_status(_by_items(12)) if has_keys else ("N/A", "No private keys/keystores in package"),
        ),
        (13, "Check JRXML files and folders in public locations", "None present", _editable_status(_by_items(13))),
        (14, "Check PDF files in public locations", "None present", _editable_status(_by_items(14))),
        (15, "Review context.xml", "No clear-text database passwords", _editable_status(_by_items(15))),
        (16, "Review all other configuration files", "No clear-text credentials", _editable_status(_by_items(16))),
        (
            17,
            "Verify source of production-sensitive configuration",
            "IT/KMU only",
            ("Fail", "Sensitive values detected in package — confirm not from Delivery")
            if any(f.status == "FAIL" and f.editable and f.category in ("secrets", "hex32") for f in active)
            else ("Manual Verification", "Attest with IT/KMU that all prod secrets came from IT/KMU"),
        ),
        (18, "Check whether Delivery supplied sensitive values", "None received", _editable_status(_by_items(18))),
        (19, "Check whether production secrets are embedded in the patch", "None present", _editable_status(_by_items(19))),
        (20, "Verify application upload/download locations", "Outside public folders", _editable_status(_by_items(20), manual_if_clean=False)),
        (21, "Verify application-generated temporary files", "Not created in public folders", _editable_status(_by_items(21), manual_if_clean=True)),
        (22, "Verify application file permissions", "Only authorised access", ("Manual Verification", "Verify on target Oracle Linux host (600/640 keystores, RO web root)")),
        (23, "Verify HTTP accessibility of sensitive files", "Sensitive files not accessible (404/403)", ("Manual Verification", "Run YSP Sec. 14.1 curl probes after deployment")),
        (24, "Record security validation results", "Evidence maintained", ("Pass", f"Generated by YSP DeployGuard at {report.generated_at}")),
    ]

    # Item 25 mirrors overall decision!
    if report.summary.decision == "READY TO DEPLOY":
        i25 = ("Pass", "All automated checks passed — complete manual sign-offs before deploy")
    elif report.summary.decision == "NEEDS REVIEW":
        i25 = ("Needs Review", f"Decision: NEEDS REVIEW ({report.summary.decision_reason})")
    else:
        i25 = ("Fail", f"Decision: DO NOT DEPLOY ({report.summary.decision_reason})")
    items_spec.append((25, "Confirm deployment readiness", "All mandatory checks passed", i25))

    return [
        ChecklistItem(no=no, item=item, expected=exp, status=st, evidence_ref=ev)
        for no, item, exp, (st, ev) in items_spec
    ]


def evaluate_report(
    report: ScanReport,
    jars_first_party: int,
    jars_third_party: int,
    jar_entries_inspected: int,
    archives_inspected: int,
    policy: Policy,
) -> ScanReport:
    report.findings = _sort_findings(report.findings)
    report.suppressed_findings = _sort_findings(report.suppressed_findings)

    categories: List[CategoryResult] = []
    categories_by_key: Dict[str, CategoryResult] = {}

    for key, name, desc, ysp_ref, comp_key in CATEGORY_DEFINITIONS:
        cat_active = [f for f in report.findings if f.category == key]
        cat_supp = [f for f in report.suppressed_findings if f.category == key]
        sev_counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
        for f in cat_active:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        fail_count = sum(1 for f in cat_active if f.status == "FAIL")
        review_count = sum(1 for f in cat_active if f.status == "NEEDS_REVIEW")

        # Mark category N/A where genuinely not applicable
        if key == "third_party_jar" and jars_third_party == 0 and not cat_active:
            status = "N/A"
            score = 100
        elif key == "ext_allowlist" and report.mode == "config" and not cat_active:
            status = "N/A"
            score = 100
        elif fail_count > 0:
            status = "FAIL"
            score = _compute_category_score(cat_active, is_third_party=(key == "third_party_jar"))
        elif review_count > 0:
            status = "NEEDS REVIEW"
            score = _compute_category_score(cat_active, is_third_party=(key == "third_party_jar"))
        else:
            status = "PASS"
            score = 100

        cr = CategoryResult(
            key=key,
            name=name,
            description=desc,
            status=status,
            score=score,
            ysp_reference=ysp_ref,
            total_findings=len(cat_active),
            fail_count=fail_count,
            review_count=review_count,
            suppressed_count=len(cat_supp),
            severity_counts=sev_counts,
            compliance=COMPLIANCE_MAP.get(comp_key, {}),
        )
        categories.append(cr)
        categories_by_key[key] = cr

    report.categories = categories

    # Compute overall UpGuard-style posture score (weighted average anchored by worst blocking findings)
    editable_active = [f for f in report.findings if f.editable]
    tp_active = [f for f in report.findings if not f.editable]
    editable_fails = [f for f in editable_active if f.status == "FAIL"]
    editable_reviews = [f for f in editable_active if f.status == "NEEDS_REVIEW"]
    all_fails = [f for f in report.findings if f.status == "FAIL"]
    all_reviews = [f for f in report.findings if f.status == "NEEDS_REVIEW"]

    overall_penalty = 0
    for f in editable_active:
        base = SEVERITY_PENALTIES.get(f.severity, 0)
        overall_penalty += base if f.status == "FAIL" else max(2, base // 2)
    for f in tp_active:
        base = SEVERITY_PENALTIES.get(f.severity, 0)
        overall_penalty += max(1, base // 4) if f.status == "NEEDS_REVIEW" else base // 2
    # Cap penalty contribution from a massive single category slightly so score stays meaningful,
    # while blocking CRITICAL failures always pull grade sharply down!
    overall_score = max(0, min(100, 100 - overall_penalty))
    if any(f.severity == "CRITICAL" and f.status == "FAIL" and f.editable for f in report.findings):
        overall_score = min(overall_score, 49)
    elif editable_fails:
        overall_score = min(overall_score, 69)

    grade = _score_to_grade(overall_score)

    # Clear Deployment Decision
    if all_fails:
        decision = "DO NOT DEPLOY"
        crit_cnt = sum(1 for f in all_fails if f.severity == "CRITICAL")
        high_cnt = sum(1 for f in all_fails if f.severity == "HIGH")
        decision_reason = (
            f"Found {len(all_fails)} issue(s) that MUST be fixed before deploying "
            f"({crit_cnt} Critical, {high_cnt} High). Please stop this deployment and fix the items below (YSP Ch. 13)."
        )
    elif all_reviews:
        decision = "NEEDS REVIEW"
        tp_note = f" (including {len(tp_active)} inside third-party JAR files)" if tp_active else ""
        decision_reason = (
            f"No blocking problems were found in our editable files, but {len(all_reviews)} item(s){tp_note} "
            f"need a quick human check with Release, AMS, or IT/KMU before going live."
        )
    else:
        decision = "READY TO DEPLOY"
        decision_reason = (
            "All automated security checks passed with zero open issues! "
            "Please complete the manual IT/KMU checks and post-deployment browser checks before closing the release."
        )

    # Summary statistics
    sev_totals = Counter({s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")})
    for f in report.findings:
        sev_totals[f.severity] += 1

    pub_records = [r for r in report.file_records if r.location_type == "public"]
    prot_records = [r for r in report.file_records if r.location_type == "protected"]
    content_scanned = sum(1 for r in report.file_records if r.scanned_content)
    metadata_only = sum(1 for r in report.file_records if not r.scanned_content)
    total_bytes = sum(r.size_bytes for r in report.file_records if not r.container_path)

    # Count actual file/entry items in not_scanned (excluding the 4 standard out-of-static-scope policy reminders)
    actual_not_scanned = sum(
        1 for n in report.not_scanned if n.item_type not in ("post_deploy_check", "runtime_check")
    )

    md = report.manifest_details or {}
    report.summary = ScanSummary(
        decision=decision,
        decision_reason=decision_reason,
        score=overall_score,
        grade=grade,
        total_files_discovered=len(report.file_records),
        files_scanned_content=content_scanned,
        files_scanned_metadata_only=metadata_only,
        files_not_scanned=actual_not_scanned,
        total_bytes_discovered=total_bytes,
        public_files_total=len(pub_records),
        public_files_allowed_core=sum(1 for r in pub_records if r.extension_tier == "core"),
        public_files_allowed_asset=sum(1 for r in pub_records if r.extension_tier == "approved_asset"),
        public_files_flagged=sum(1 for r in pub_records if r.extension_tier == "unapproved"),
        protected_files_total=len(prot_records),
        jars_total=jars_first_party + jars_third_party,
        jars_first_party=jars_first_party,
        jars_third_party=jars_third_party,
        jar_entries_inspected=jar_entries_inspected,
        archives_inspected=archives_inspected,
        total_findings=len(report.findings) + len(report.suppressed_findings),
        active_findings=len(report.findings),
        suppressed_findings=len(report.suppressed_findings),
        editable_fail_findings=len(editable_fails),
        editable_review_findings=len(editable_reviews),
        third_party_jar_findings=len(tp_active),
        severity_counts=dict(sev_totals),
        manifest_status=md.get("status", "Not Provided"),
        manifest_matched=md.get("matched", 0),
        manifest_mismatched=md.get("mismatched", 0),
        manifest_missing=md.get("missing", 0),
        manifest_unlisted=md.get("unlisted", 0),
    )

    report.checklist = _build_checklist(report, categories_by_key)
    return report
