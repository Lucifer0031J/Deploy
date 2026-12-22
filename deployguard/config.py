"""Policy, allow-list, and exception register management."""

import datetime
import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


DEFAULT_CORE_PUBLIC_EXTENSIONS = [".html", ".js", ".css", ".jsp"]
DEFAULT_ASSET_PUBLIC_EXTENSIONS = [
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".bmp",
    ".avif",
    ".svg",
]

DEFAULT_PROTECTED_DIRS = ["web-inf", "meta-inf"]

DEFAULT_FIRST_PARTY_JAR_PATTERNS = [
    "ysp-*",
    "ysp_*",
    "customerone*",
    "yalamanchili*",
]

DEFAULT_FIRST_PARTY_VENDORS = [
    "yalamanchili",
    "ysp",
]

DEFAULT_TEXT_SCAN_EXTENSIONS = [
    ".properties",
    ".yml",
    ".yaml",
    ".xml",
    ".conf",
    ".cfg",
    ".ini",
    ".env",
    ".json",
    ".js",
    ".mjs",
    ".cjs",
    ".jsp",
    ".jspx",
    ".jsf",
    ".html",
    ".htm",
    ".svg",
    ".css",
    ".sh",
    ".bat",
    ".cmd",
    ".ps1",
    ".sql",
    ".txt",
    ".md",
    ".jrxml",
    ".tld",
    ".mf",
    ".pem",
    ".crt",
    ".cer",
    ".key",
    ".log",
    ".csv",
]

DEFAULT_ARCHIVE_EXTENSIONS = [".zip", ".war", ".ear", ".tar", ".tgz"]
DEFAULT_JAR_EXTENSIONS = [".jar"]


@dataclass
class Policy:
    name: str = "YSP Standard Web Deployment Policy"
    profile: str = "standard-web"
    # STRICT WHITELIST ONLY — NO BLACKLISTING FOR PUBLIC EXTENSIONS
    allowed_core_extensions: List[str] = field(
        default_factory=lambda: list(DEFAULT_CORE_PUBLIC_EXTENSIONS)
    )
    allowed_asset_extensions: List[str] = field(
        default_factory=lambda: list(DEFAULT_ASSET_PUBLIC_EXTENSIONS)
    )
    # In strict CISO mode, tier-2 asset extensions are flagged as NEEDS_REVIEW instead of allowed
    treat_asset_extensions_as_review: bool = False
    allow_jspx_in_public: bool = False
    protected_dirs: List[str] = field(default_factory=lambda: list(DEFAULT_PROTECTED_DIRS))
    first_party_jar_patterns: List[str] = field(
        default_factory=lambda: list(DEFAULT_FIRST_PARTY_JAR_PATTERNS)
    )
    first_party_vendors: List[str] = field(
        default_factory=lambda: list(DEFAULT_FIRST_PARTY_VENDORS)
    )
    # If False (default), findings in third-party JARs are NEEDS_REVIEW (cannot be modified directly)
    fail_on_third_party_jar_secrets: bool = False
    fail_on_third_party_jar_private_key: bool = False
    # Scanner safety limits
    max_file_size_bytes: int = 10 * 1024 * 1024  # 10 MB per text file
    max_archive_entry_bytes: int = 50 * 1024 * 1024  # 50 MB per archive member
    max_total_uncompressed_bytes: int = 500 * 1024 * 1024  # 500 MB per root archive
    max_archive_entries: int = 50000
    max_compression_ratio: float = 100.0
    max_archive_depth: int = 3
    max_session_timeout_minutes: int = 30
    inspect_jars: bool = True
    inspect_nested_archives: bool = True
    text_scan_extensions: List[str] = field(
        default_factory=lambda: list(DEFAULT_TEXT_SCAN_EXTENSIONS)
    )

    def core_ext_set(self) -> Set[str]:
        s = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in self.allowed_core_extensions}
        if self.allow_jspx_in_public:
            s.add(".jspx")
        return s

    def asset_ext_set(self) -> Set[str]:
        return {e.lower() if e.startswith(".") else f".{e.lower()}" for e in self.allowed_asset_extensions}

    def protected_dir_set(self) -> Set[str]:
        return {d.lower().strip("/") for d in self.protected_dirs}

    def text_ext_set(self) -> Set[str]:
        return {e.lower() if e.startswith(".") else f".{e.lower()}" for e in self.text_scan_extensions}

    def is_first_party_jar(self, jar_filename: str, manifest_text: str = "") -> bool:
        name_lower = jar_filename.lower()
        for pat in self.first_party_jar_patterns:
            if fnmatch.fnmatch(name_lower, pat.lower()):
                return True
        if manifest_text:
            ml = manifest_text.lower()
            for line in ml.splitlines():
                if any(
                    line.startswith(k)
                    for k in ("implementation-vendor:", "bundle-vendor:", "specification-vendor:")
                ):
                    for vendor in self.first_party_vendors:
                        if vendor.lower() in line:
                            return True
        return False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Policy":
        p = cls()
        for key, value in data.items():
            if hasattr(p, key):
                setattr(p, key, value)
        return p


def load_policy(policy_path: Optional[str] = None, profile: Optional[str] = None) -> Policy:
    """Load policy from a JSON file, built-in profile, or defaults."""
    if policy_path:
        path = Path(policy_path)
        with path.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            raise ValueError(f"Policy file must contain a JSON object: {policy_path}")
        return Policy.from_dict(raw)

    if profile == "strict-ciso":
        return Policy(
            name="YSP Strict CISO Baseline Policy",
            profile="strict-ciso",
            allowed_core_extensions=list(DEFAULT_CORE_PUBLIC_EXTENSIONS),
            allowed_asset_extensions=list(DEFAULT_ASSET_PUBLIC_EXTENSIONS),
            treat_asset_extensions_as_review=True,
        )

    return Policy()


@dataclass
class ExceptionRule:
    rule_id: str  # exact rule_id or "*"
    path_pattern: str  # glob pattern matched against file_path (case-insensitive)
    reason: str
    approved_by: str
    approval_ref: str
    expires_on: Optional[str] = None  # YYYY-MM-DD
    sha256: Optional[str] = None  # optional exact hash binding
    location_type: Optional[str] = None  # optional filter e.g. jar_third_party

    def is_expired(self, today: Optional[datetime.date] = None) -> bool:
        if not self.expires_on:
            return False
        today = today or datetime.date.today()
        try:
            exp = datetime.date.fromisoformat(self.expires_on.strip())
            return today > exp
        except ValueError:
            return True  # invalid date treated as expired for safety

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "path_pattern": self.path_pattern,
            "reason": self.reason,
            "approved_by": self.approved_by,
            "approval_ref": self.approval_ref,
            "expires_on": self.expires_on,
            "sha256": self.sha256,
            "location_type": self.location_type,
        }


def load_exceptions(exceptions_path: Optional[str]) -> Tuple[List[ExceptionRule], List[Dict[str, Any]]]:
    """Load exception rules, separating active vs expired rules."""
    if not exceptions_path:
        return ([], [])
    path = Path(exceptions_path)
    with path.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)
    entries = raw.get("exceptions", []) if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise ValueError("Exceptions file must contain a list or {'exceptions': [...]} object.")

    active: List[ExceptionRule] = []
    expired: List[Dict[str, Any]] = []
    today = datetime.date.today()
    for item in entries:
        rule = ExceptionRule(
            rule_id=str(item.get("rule_id", "*")).strip(),
            path_pattern=str(item.get("path_pattern", "")).strip(),
            reason=str(item.get("reason", "")).strip(),
            approved_by=str(item.get("approved_by", "")).strip(),
            approval_ref=str(item.get("approval_ref", "")).strip(),
            expires_on=item.get("expires_on"),
            sha256=item.get("sha256"),
            location_type=item.get("location_type"),
        )
        if not rule.path_pattern or not rule.approved_by or not rule.approval_ref:
            raise ValueError(
                f"Exception rule missing required field (path_pattern, approved_by, approval_ref): {item}"
            )
        if rule.is_expired(today):
            expired.append(rule.to_dict())
        else:
            active.append(rule)
    return (active, expired)


def match_exception(
    rule: ExceptionRule,
    finding_rule_id: str,
    file_path: str,
    file_sha256: str = "",
    location_type: str = "",
) -> bool:
    if rule.rule_id != "*" and not fnmatch.fnmatch(finding_rule_id, rule.rule_id):
        return False
    if rule.location_type and rule.location_type != location_type:
        return False
    norm_path = file_path.replace("\\", "/").lower()
    norm_pattern = rule.path_pattern.replace("\\", "/").lower()
    if not fnmatch.fnmatch(norm_path, norm_pattern):
        return False
    if rule.sha256 and file_sha256 and rule.sha256.lower() != file_sha256.lower():
        return False
    return True
