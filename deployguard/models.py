"""Data models for YSP DeployGuard."""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}

SEVERITY_PENALTIES = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 0,
}


@dataclass
class Finding:
    id: str
    rule_id: str
    category: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    status: str  # FAIL, NEEDS_REVIEW, SUPPRESSED, INFO
    title: str
    description: str
    file_path: str
    location_type: str  # public, protected, jar_first_party, jar_third_party, archive, config, root
    editable: bool
    line_number: Optional[int] = None
    parameter_name: Optional[str] = None
    redacted_evidence: str = ""
    remediation: str = ""
    ysp_reference: str = ""
    compliance: Dict[str, str] = field(default_factory=dict)
    container_path: Optional[str] = None  # outer JAR/WAR/ZIP path if nested
    fingerprint: Optional[str] = None  # short non-reversible hash for reuse correlation
    suppression_info: Optional[Dict[str, Any]] = None
    checklist_items: List[int] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FileRecord:
    path: str
    location_type: str  # public, protected, jar_first_party, jar_third_party, archive, config
    extension: str
    size_bytes: int
    sha256: str
    scanned_content: bool
    scan_note: str = ""
    container_path: Optional[str] = None
    manifest_status: str = "N/A"  # MATCH, MISMATCH, UNLISTED, N/A
    is_hidden: bool = False
    is_symlink: bool = False
    extension_tier: str = ""  # core, approved_asset, protected_component, unapproved, n/a

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NotScannedRecord:
    path: str
    item_type: str  # file, archive_entry, symlink, directory, runtime_check, post_deploy_check
    reason_category: str  # Binary Asset, Bytecode, Encrypted/Protected, Size Limit, Depth Limit, Zip Bomb Guard, Symlink, Corrupt/Unreadable, Out of Static Scope
    reason_detail: str
    size_bytes: int = 0
    container_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CategoryResult:
    key: str
    name: str
    description: str
    status: str  # PASS, FAIL, NEEDS_REVIEW, N/A
    score: int  # 0-100
    ysp_reference: str
    total_findings: int = 0
    fail_count: int = 0
    review_count: int = 0
    suppressed_count: int = 0
    severity_counts: Dict[str, int] = field(default_factory=dict)
    compliance: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ChecklistItem:
    no: int
    item: str
    expected: str
    status: str  # Pass, Fail, Needs Review, Manual Verification, N/A
    evidence_ref: str
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ConfigDiffRecord:
    file_path: str
    baseline_path: str
    added_lines: int
    removed_lines: int
    diff_lines: List[str]  # redacted unified diff lines

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanSummary:
    decision: str  # READY TO DEPLOY, NEEDS REVIEW, DO NOT DEPLOY
    decision_reason: str
    score: int  # 0-100
    grade: str  # A, B, C, D, F
    total_files_discovered: int = 0
    files_scanned_content: int = 0
    files_scanned_metadata_only: int = 0
    files_not_scanned: int = 0
    total_bytes_discovered: int = 0
    public_files_total: int = 0
    public_files_allowed_core: int = 0
    public_files_allowed_asset: int = 0
    public_files_flagged: int = 0
    protected_files_total: int = 0
    jars_total: int = 0
    jars_first_party: int = 0
    jars_third_party: int = 0
    jar_entries_inspected: int = 0
    archives_inspected: int = 0
    total_findings: int = 0
    active_findings: int = 0
    suppressed_findings: int = 0
    editable_fail_findings: int = 0
    editable_review_findings: int = 0
    third_party_jar_findings: int = 0
    severity_counts: Dict[str, int] = field(default_factory=dict)
    manifest_status: str = "Not Provided"
    manifest_matched: int = 0
    manifest_mismatched: int = 0
    manifest_missing: int = 0
    manifest_unlisted: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    tool_name: str
    tool_version: str
    guideline_version: str
    generated_at: str
    scan_duration_ms: int
    target_path: str
    target_type: str  # directory, archive
    mode: str  # auto, webapp, patch, config
    app_name: str
    deployment_ref: str
    environment: str
    policy_name: str
    policy_profile: str
    reviewer: str
    package_sha256: str
    allowed_core_extensions: List[str]
    allowed_asset_extensions: List[str]
    summary: ScanSummary
    categories: List[CategoryResult]
    findings: List[Finding]
    suppressed_findings: List[Finding]
    file_records: List[FileRecord]
    not_scanned: List[NotScannedRecord]
    checklist: List[ChecklistItem]
    config_diffs: List[ConfigDiffRecord] = field(default_factory=list)
    extension_breakdown: Dict[str, int] = field(default_factory=dict)
    not_scanned_breakdown: Dict[str, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    expired_exceptions: List[Dict[str, Any]] = field(default_factory=list)
    manifest_details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "guideline_version": self.guideline_version,
            "generated_at": self.generated_at,
            "scan_duration_ms": self.scan_duration_ms,
            "target_path": self.target_path,
            "target_type": self.target_type,
            "mode": self.mode,
            "app_name": self.app_name,
            "deployment_ref": self.deployment_ref,
            "environment": self.environment,
            "policy_name": self.policy_name,
            "policy_profile": self.policy_profile,
            "reviewer": self.reviewer,
            "package_sha256": self.package_sha256,
            "allowed_core_extensions": self.allowed_core_extensions,
            "allowed_asset_extensions": self.allowed_asset_extensions,
            "summary": self.summary.to_dict(),
            "categories": [c.to_dict() for c in self.categories],
            "findings": [f.to_dict() for f in self.findings],
            "suppressed_findings": [f.to_dict() for f in self.suppressed_findings],
            "file_records": [r.to_dict() for r in self.file_records],
            "not_scanned": [n.to_dict() for n in self.not_scanned],
            "checklist": [c.to_dict() for c in self.checklist],
            "config_diffs": [d.to_dict() for d in self.config_diffs],
            "extension_breakdown": self.extension_breakdown,
            "not_scanned_breakdown": self.not_scanned_breakdown,
            "warnings": self.warnings,
            "expired_exceptions": self.expired_exceptions,
            "manifest_details": self.manifest_details,
        }
