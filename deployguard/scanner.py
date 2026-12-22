"""Core scanning engine for directories, archives (.zip/.war/.tar/.tgz), and JARs."""

import datetime
import difflib
import hashlib
import io
import os
import re
import tarfile
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

from . import __guideline_version__, __version__
from .config import ExceptionRule, Policy, match_exception
from .evaluator import evaluate_report
from .models import (
    ConfigDiffRecord,
    FileRecord,
    Finding,
    NotScannedRecord,
    ScanReport,
)
from .redactor import redact_line
from .rules import (
    COMPLIANCE_MAP,
    check_backup_filename,
    check_key_file,
    check_protected_unnecessary_ext,
    classify_public_extension,
    get_effective_extension,
    is_hidden_path,
    is_test_jsp_name,
    scan_text_content,
)


_BINARY_ASSET_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".avif", ".tif", ".tiff",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".webm",
}
_ARCHIVE_EXTS = {".zip", ".war", ".ear", ".tar", ".tgz"}
_TAR_SUFFIXES = (".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")
_CONFIG_EXTS = {".properties", ".yml", ".yaml", ".xml", ".conf", ".cfg", ".ini", ".env", ".json"}
_MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_tar_name(name: str) -> bool:
    nl = name.lower()
    return any(nl.endswith(s) for s in _TAR_SUFFIXES)


def _is_unsafe_archive_path(member_name: str) -> bool:
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:/", normalized):
        return True
    parts = PurePosixPath(normalized).parts
    if ".." in parts:
        return True
    if "\x00" in member_name:
        return True
    return False


def _decode_text_safe(data: bytes) -> Optional[str]:
    if b"\x00" in data[:4096]:
        return None
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def _parse_manifest_file(manifest_path: Optional[str]) -> Dict[str, str]:
    """Parse SHA-256 manifest file (<sha256>  <path>)."""
    mapping: Dict[str, str] = {}
    if not manifest_path:
        return mapping
    p = Path(manifest_path)
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = _MANIFEST_LINE_RE.match(line)
            if m:
                digest = m.group(1).lower()
                rel = m.group(2).replace("\\", "/").lstrip("./")
                mapping[rel] = digest
    return mapping


def _detect_effective_mode(target_path: Path, requested_mode: str) -> str:
    if requested_mode != "auto":
        return requested_mode
    if target_path.is_file():
        if target_path.suffix.lower() in (".war", ".ear", ".zip") or _is_tar_name(target_path.name):
            return "webapp"
        return "patch"
    # Directory: check if WEB-INF / META-INF exists anywhere near top level
    try:
        entries = {e.name.lower() for e in target_path.iterdir()}
    except OSError:
        return "webapp"
    if "web-inf" in entries or "meta-inf" in entries:
        return "webapp"
    # If directory contains only config files and no web/jsp/html/js/css
    has_web = False
    has_cfg = False
    count = 0
    for _, dirs, files in os.walk(target_path):
        for d in dirs:
            if d.lower() in ("web-inf", "meta-inf"):
                return "webapp"
        for f in files:
            count += 1
            ext = get_effective_extension(f)
            if ext in (".jsp", ".jspx", ".html", ".htm", ".js", ".css"):
                has_web = True
            elif ext in _CONFIG_EXTS:
                has_cfg = True
            if count > 400:
                break
        if has_web or count > 400:
            break
    if has_cfg and not has_web:
        return "config"
    return "webapp"


class DeploymentScanner:
    def __init__(
        self,
        policy: Policy,
        exceptions: Optional[List[ExceptionRule]] = None,
        expired_exceptions: Optional[List[Dict]] = None,
        mode: str = "auto",
        app_name: str = "Application",
        deployment_ref: str = "UNSPECIFIED",
        environment: str = "Production",
        reviewer: str = "",
        manifest_path: Optional[str] = None,
        baseline_path: Optional[str] = None,
    ):
        self.policy = policy
        self.exceptions = exceptions or []
        self.expired_exceptions = expired_exceptions or []
        self.requested_mode = mode
        self.effective_mode = mode
        self.app_name = app_name
        self.deployment_ref = deployment_ref
        self.environment = environment
        self.reviewer = reviewer
        self.manifest_path = manifest_path
        self.baseline_path = baseline_path

        self.findings: List[Finding] = []
        self.suppressed_findings: List[Finding] = []
        self.file_records: List[FileRecord] = []
        self.not_scanned: List[NotScannedRecord] = []
        self.config_diffs: List[ConfigDiffRecord] = []
        self.warnings: List[str] = []

        self._finding_seq = 0
        self._hex32_fingerprints: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
        # Stats trackers
        self.jars_first_party = 0
        self.jars_third_party = 0
        self.jar_entries_inspected = 0
        self.archives_inspected = 0
        self._total_uncompressed_read = 0
        self._manifest_map: Dict[str, str] = {}
        self._manifest_seen: set = set()
        self.manifest_details: Dict = {}
        self._baseline_root: Optional[Path] = Path(baseline_path) if baseline_path else None
        self._file_hash_map: Dict[str, str] = {}

    def _next_id(self) -> str:
        self._finding_seq += 1
        return f"F-{self._finding_seq:04d}"

    def _classify_location(self, rel_path: str) -> str:
        if self.effective_mode == "config":
            return "config"
        parts = [p.lower() for p in rel_path.replace("\\", "/").split("/") if p]
        protected = self.policy.protected_dir_set()
        for part in parts[:-1]:
            if part in protected:
                return "protected"
        return "public"

    def _add_finding(
        self,
        rule_id: str,
        category: str,
        severity: str,
        status: str,
        title: str,
        description: str,
        file_path: str,
        location_type: str,
        editable: bool,
        file_sha256: str = "",
        line_number: Optional[int] = None,
        parameter_name: Optional[str] = None,
        redacted_evidence: str = "",
        remediation: str = "",
        ysp_reference: str = "",
        compliance: Optional[Dict[str, str]] = None,
        container_path: Optional[str] = None,
        fingerprint: Optional[str] = None,
        checklist_items: Optional[List[int]] = None,
        tags: Optional[List[str]] = None,
    ) -> None:
        # Check suppression / exception rules
        matched_rule = None
        for rule in self.exceptions:
            if match_exception(rule, rule_id, file_path, file_sha256, location_type):
                matched_rule = rule
                break

        suppression_info = None
        final_status = status
        if matched_rule:
            final_status = "SUPPRESSED"
            suppression_info = matched_rule.to_dict()

        finding = Finding(
            id=self._next_id(),
            rule_id=rule_id,
            category=category,
            severity=severity,
            status=final_status,
            title=title,
            description=description,
            file_path=file_path,
            location_type=location_type,
            editable=editable,
            line_number=line_number,
            parameter_name=parameter_name,
            redacted_evidence=redacted_evidence,
            remediation=remediation,
            ysp_reference=ysp_reference,
            compliance=compliance or {},
            container_path=container_path,
            fingerprint=fingerprint,
            suppression_info=suppression_info,
            checklist_items=checklist_items or [],
            tags=tags or [],
        )
        if final_status == "SUPPRESSED":
            self.suppressed_findings.append(finding)
        else:
            self.findings.append(finding)

    def _add_raw_hit(
        self,
        raw: Dict,
        file_path: str,
        location_type: str,
        editable: bool,
        file_sha256: str = "",
        container_path: Optional[str] = None,
    ) -> None:
        fp = raw.get("fingerprint")
        if fp and raw.get("rule_id") in ("SEC-HEX32-VERIFY", "SEC-HEX32-PLAINTEXT"):
            self._hex32_fingerprints[fp].append(
                (file_path, raw.get("parameter_name") or "", location_type)
            )
        self._add_finding(
            rule_id=raw["rule_id"],
            category=raw["category"],
            severity=raw["severity"],
            status=raw["status"],
            title=raw["title"],
            description=raw["description"],
            file_path=file_path,
            location_type=location_type,
            editable=editable,
            file_sha256=file_sha256,
            line_number=raw.get("line_number"),
            parameter_name=raw.get("parameter_name"),
            redacted_evidence=raw.get("redacted_evidence", ""),
            remediation=raw.get("remediation", ""),
            ysp_reference=raw.get("ysp_reference", ""),
            compliance=raw.get("compliance", {}),
            container_path=container_path,
            fingerprint=fp,
            checklist_items=raw.get("checklist_items", []),
            tags=raw.get("tags", []),
        )

    def scan(self, target: str) -> ScanReport:
        start = time.monotonic()
        target_path = Path(target).resolve()
        if not target_path.exists():
            raise FileNotFoundError(f"Target path does not exist: {target_path}")

        self.effective_mode = _detect_effective_mode(target_path, self.requested_mode)

        # Load SHA-256 manifest if provided
        if self.manifest_path:
            self._manifest_map = _parse_manifest_file(self.manifest_path)

        package_sha256 = "N/A (directory scan)"
        target_type = "directory" if target_path.is_dir() else "archive"

        if target_path.is_dir():
            self._scan_directory(target_path)
        else:
            package_sha256 = _sha256_file(target_path)
            size = target_path.stat().st_size
            manifest_status = self._check_manifest_entry(target_path.name, package_sha256)
            self.file_records.append(
                FileRecord(
                    path=target_path.name,
                    location_type="archive",
                    extension=get_effective_extension(target_path.name),
                    size_bytes=size,
                    sha256=package_sha256,
                    scanned_content=True,
                    scan_note="Root package archive inspected in-memory",
                    manifest_status=manifest_status,
                    extension_tier="n/a",
                )
            )
            data = target_path.read_bytes()
            if target_path.suffix.lower() == ".jar":
                self._inspect_jar_bytes(target_path.name, data, depth=0)
            elif zipfile.is_zipfile(io.BytesIO(data)):
                self._inspect_zip_bytes(target_path.name, data, depth=0, is_jar=False, jar_is_first_party=True)
            elif _is_tar_name(target_path.name):
                self._inspect_tar_bytes(target_path.name, data, depth=0)
            else:
                self.not_scanned.append(
                    NotScannedRecord(
                        path=target_path.name,
                        item_type="file",
                        reason_category="Unsupported Archive",
                        reason_detail="Single target file is not a recognized .zip/.war/.ear/.jar/.tar/.tgz archive.",
                        size_bytes=size,
                    )
                )

        # Cross-file 32-hex reuse check (YSP Sec. 7.3)
        self._check_hex32_reuse()

        # Finalize manifest verification results
        self._finalize_manifest()

        # Always document out-of-static-scope checks honestly
        self._append_standard_not_scanned_notes()

        # Warn on expired exceptions
        for exp in self.expired_exceptions:
            self.warnings.append(
                f"Expired exception ignored: rule={exp.get('rule_id')} pattern={exp.get('path_pattern')} expired={exp.get('expires_on')}"
            )

        # Extension & not-scanned breakdowns
        ext_counter: Counter = Counter()
        for r in self.file_records:
            if not r.container_path:
                ext_label = r.extension if r.extension else "(no extension)"
                ext_counter[ext_label] += 1
        ns_counter: Counter = Counter()
        for ns in self.not_scanned:
            ns_counter[ns.reason_category] += 1

        duration_ms = int((time.monotonic() - start) * 1000)

        # Build partial report then evaluate scorecard/decision/checklist
        report = ScanReport(
            tool_name="YSP DeployGuard",
            tool_version=__version__,
            guideline_version=__guideline_version__,
            generated_at=datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(timespec="seconds"),
            scan_duration_ms=duration_ms,
            target_path=str(target_path),
            target_type=target_type,
            mode=self.effective_mode,
            app_name=self.app_name,
            deployment_ref=self.deployment_ref,
            environment=self.environment,
            policy_name=self.policy.name,
            policy_profile=self.policy.profile,
            reviewer=self.reviewer,
            package_sha256=package_sha256,
            allowed_core_extensions=sorted(self.policy.core_ext_set()),
            allowed_asset_extensions=sorted(self.policy.asset_ext_set()),
            summary=None,  # type: ignore
            categories=[],
            findings=self.findings,
            suppressed_findings=self.suppressed_findings,
            file_records=self.file_records,
            not_scanned=self.not_scanned,
            checklist=[],
            config_diffs=self.config_diffs,
            extension_breakdown=dict(ext_counter.most_common()),
            not_scanned_breakdown=dict(ns_counter.most_common()),
            warnings=self.warnings,
            expired_exceptions=self.expired_exceptions,
            manifest_details=self.manifest_details,
        )

        evaluate_report(
            report=report,
            jars_first_party=self.jars_first_party,
            jars_third_party=self.jars_third_party,
            jar_entries_inspected=self.jar_entries_inspected,
            archives_inspected=self.archives_inspected,
            policy=self.policy,
        )
        return report

    def _scan_directory(self, root: Path) -> None:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            # Sort deterministically for audit reproducibility
            dirnames.sort()
            filenames.sort()

            current_dir = Path(dirpath)
            # Check symlinked directories — never follow!
            safe_dirnames = []
            for dname in dirnames:
                full_d = current_dir / dname
                rel_d = full_d.relative_to(root).as_posix() + "/"
                if full_d.is_symlink():
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_d,
                            item_type="symlink",
                            reason_category="Symlink",
                            reason_detail="Symbolic link directory skipped (not followed for security safety).",
                        )
                    )
                    self._add_finding(
                        rule_id="INT-SYMLINK",
                        category="integrity",
                        severity="HIGH",
                        status="FAIL",
                        title=f"Symbolic link directory detected: '{rel_d}'",
                        description="Symbolic links inside deployment packages can escape the web root and expose arbitrary server files (YSP Sec. 4.5 & Table 12-1).",
                        file_path=rel_d,
                        location_type=self._classify_location(rel_d),
                        editable=True,
                        remediation="Remove symbolic link from deployment package and confirm allowLinking=\"false\" in Tomcat.",
                        ysp_reference="YSP Sec. 4.5 & Table 12-1",
                        compliance=COMPLIANCE_MAP["integrity"],
                        checklist_items=[1, 22],
                        tags=["symlink"],
                    )
                    continue
                # Flag JRXML report folders in public web locations (YSP Sec. 10.1)
                if dname.lower() == "jrxml" and self._classify_location(rel_d) == "public":
                    self._add_finding(
                        rule_id="PUB-JRXML-FOLDER",
                        category="reports_pdf",
                        severity="HIGH",
                        status="FAIL",
                        title=f"Report folder ('jrxml/') found in public folder: '{rel_d}'",
                        description="Report folders (jrxml) must not be inside public folders because anyone could download report files and see database queries (YSP Sec. 10.1).",
                        file_path=rel_d,
                        location_type="public",
                        editable=True,
                        remediation="Move this folder inside a protected folder (like WEB-INF/reports/) or outside webapps.",
                        ysp_reference="YSP Sec. 10.1",
                        compliance=COMPLIANCE_MAP["reports_pdf"],
                        checklist_items=[13, 23],
                        tags=["jrxml", "public"],
                    )
                # Check hidden / VCS directory (still inspect inside to catch secrets!)
                safe_dirnames.append(dname)
            dirnames[:] = safe_dirnames

            for fname in filenames:
                full_f = current_dir / fname
                rel_f = full_f.relative_to(root).as_posix()

                if full_f.is_symlink():
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="symlink",
                            reason_category="Symlink",
                            reason_detail="Symbolic link file skipped (not followed for security safety).",
                        )
                    )
                    self._add_finding(
                        rule_id="INT-SYMLINK",
                        category="integrity",
                        severity="HIGH",
                        status="FAIL",
                        title=f"Symbolic link file detected: '{rel_f}'",
                        description="Symbolic links are not permitted in deployment packages (YSP Sec. 4.5).",
                        file_path=rel_f,
                        location_type=self._classify_location(rel_f),
                        editable=True,
                        remediation="Replace symbolic link with actual approved file or remove it.",
                        ysp_reference="YSP Sec. 4.5",
                        compliance=COMPLIANCE_MAP["integrity"],
                        checklist_items=[1, 22],
                        tags=["symlink"],
                    )
                    continue

                try:
                    size = full_f.stat().st_size
                except OSError as exc:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="file",
                            reason_category="Corrupt/Unreadable",
                            reason_detail=f"Could not stat file: {exc}",
                        )
                    )
                    continue

                location_type = self._classify_location(rel_f)
                try:
                    digest = _sha256_file(full_f)
                except OSError as exc:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="file",
                            reason_category="Corrupt/Unreadable",
                            reason_detail=f"Could not read file for hashing: {exc}",
                            size_bytes=size,
                        )
                    )
                    continue

                self._file_hash_map[rel_f] = digest
                manifest_status = self._check_manifest_entry(rel_f, digest)

                ext = get_effective_extension(fname)
                is_hid, hid_reason = is_hidden_path(rel_f)

                # Metadata & policy checks (whitelist, backup, hidden, JRXML/PDF, keys)
                ext_tier = self._run_path_checks(
                    rel_f, fname, ext, location_type, size, digest, is_hid, hid_reason, editable=True
                )

                scanned_content = False
                scan_note = ""

                # Decide content inspection
                if ext == ".jar" and self.policy.inspect_jars:
                    if size > self.policy.max_archive_entry_bytes:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=rel_f,
                                item_type="file",
                                reason_category="Size Limit",
                                reason_detail=f"JAR exceeds max archive inspection size ({self.policy.max_archive_entry_bytes // (1024*1024)} MB).",
                                size_bytes=size,
                            )
                        )
                        scan_note = "Skipped JAR content (exceeds size limit)"
                    else:
                        try:
                            data = full_f.read_bytes()
                            self._inspect_jar_bytes(rel_f, data, depth=0)
                            scanned_content = True
                            scan_note = "JAR archive inspected in-memory"
                        except OSError as exc:
                            self.not_scanned.append(
                                NotScannedRecord(
                                    path=rel_f,
                                    item_type="file",
                                    reason_category="Corrupt/Unreadable",
                                    reason_detail=f"Could not read JAR: {exc}",
                                    size_bytes=size,
                                )
                            )
                elif (ext in _ARCHIVE_EXTS or _is_tar_name(fname)) and self.policy.inspect_nested_archives:
                    if size > self.policy.max_archive_entry_bytes:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=rel_f,
                                item_type="file",
                                reason_category="Size Limit",
                                reason_detail=f"Archive exceeds max nested inspection size ({self.policy.max_archive_entry_bytes // (1024*1024)} MB).",
                                size_bytes=size,
                            )
                        )
                        scan_note = "Skipped archive content (exceeds size limit)"
                    else:
                        try:
                            data = full_f.read_bytes()
                            if zipfile.is_zipfile(io.BytesIO(data)):
                                self._inspect_zip_bytes(rel_f, data, depth=1, is_jar=False, jar_is_first_party=True)
                                scanned_content = True
                                scan_note = "Nested archive inspected in-memory"
                            elif _is_tar_name(fname):
                                self._inspect_tar_bytes(rel_f, data, depth=1)
                                scanned_content = True
                                scan_note = "Nested tar archive inspected in-memory"
                            else:
                                scan_note = "Unrecognized archive format (flagged by path policy)"
                        except OSError as exc:
                            self.not_scanned.append(
                                NotScannedRecord(
                                    path=rel_f,
                                    item_type="file",
                                    reason_category="Corrupt/Unreadable",
                                    reason_detail=f"Could not read archive: {exc}",
                                    size_bytes=size,
                                )
                            )
                elif ext == ".class":
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="file",
                            reason_category="Bytecode",
                            reason_detail="Compiled Java .class bytecode is hashed and path-checked but not decompiled.",
                            size_bytes=size,
                        )
                    )
                    scan_note = "Hashed & path-checked only (.class bytecode not decompiled)"
                elif ext in (".p12", ".pfx", ".jceks", ".jks"):
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="file",
                            reason_category="Encrypted/Protected",
                            reason_detail="Password-protected keystore contents require manual keytool verification with IT/KMU custody (password never passed to scanner).",
                            size_bytes=size,
                        )
                    )
                    scan_note = "Hashed & format-checked (keystore contents require keytool + IT/KMU)"
                elif ext in _BINARY_ASSET_EXTS:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="file",
                            reason_category="Binary Asset",
                            reason_detail="Binary image/font/media asset — extension whitelisted & hashed; pixel/binary payload not text-scanned.",
                            size_bytes=size,
                        )
                    )
                    scan_note = "Hashed & extension-checked (binary media)"
                elif ext in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jasper", ".der"):
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="file",
                            reason_category="Binary Document",
                            reason_detail="Binary document/compiled report format — extension/location checked & hashed; internal content not parsed.",
                            size_bytes=size,
                        )
                    )
                    scan_note = "Hashed & policy-checked (binary document)"
                elif size > self.policy.max_file_size_bytes:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=rel_f,
                            item_type="file",
                            reason_category="Size Limit",
                            reason_detail=f"File exceeds max text inspection size ({self.policy.max_file_size_bytes // (1024*1024)} MB).",
                            size_bytes=size,
                        )
                    )
                    scan_note = "Skipped content scan (exceeds size limit)"
                elif ext in self.policy.text_ext_set() or fname.lower().endswith(("_backup", ".bak", ".old", ".orig", "~")):
                    try:
                        data = full_f.read_bytes()
                        text = _decode_text_safe(data)
                        if text is None:
                            self.not_scanned.append(
                                NotScannedRecord(
                                    path=rel_f,
                                    item_type="file",
                                    reason_category="Binary Asset",
                                    reason_detail="File appears to contain binary bytes (NUL detected); content scan skipped.",
                                    size_bytes=size,
                                )
                            )
                            scan_note = "Skipped content (binary bytes detected)"
                        else:
                            scanned_content = True
                            scan_note = "Full text & rule scan completed"
                            raw_hits = scan_text_content(
                                rel_f, text, ext, location_type, editable=True, policy=self.policy
                            )
                            for raw in raw_hits:
                                self._add_raw_hit(raw, rel_f, location_type, editable=True, file_sha256=digest)
                            # Config baseline diff (YSP Sec. 6.6)
                            if self._baseline_root and ext in _CONFIG_EXTS:
                                self._diff_against_baseline(rel_f, text)
                    except OSError as exc:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=rel_f,
                                item_type="file",
                                reason_category="Corrupt/Unreadable",
                                reason_detail=f"Failed to read text content: {exc}",
                                size_bytes=size,
                            )
                        )
                else:
                    # Unknown extension: still hashed & flagged if public! Try quick text sniff only if small
                    if size <= 1024 * 1024:
                        try:
                            data = full_f.read_bytes()
                            text = _decode_text_safe(data)
                            if text is not None:
                                scanned_content = True
                                scan_note = "Text sniffed & rule-scanned (unlisted extension)"
                                raw_hits = scan_text_content(
                                    rel_f, text, ext, location_type, editable=True, policy=self.policy
                                )
                                for raw in raw_hits:
                                    self._add_raw_hit(raw, rel_f, location_type, editable=True, file_sha256=digest)
                            else:
                                self.not_scanned.append(
                                    NotScannedRecord(
                                        path=rel_f,
                                        item_type="file",
                                        reason_category="Binary Asset",
                                        reason_detail=f"Unrecognized binary file ({ext or 'no ext'}); hashed & extension-checked.",
                                        size_bytes=size,
                                    )
                                )
                                scan_note = "Hashed & path-checked (binary content)"
                        except OSError:
                            pass
                    else:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=rel_f,
                                item_type="file",
                                reason_category="Size Limit",
                                reason_detail=f"Unrecognized file type exceeds sniff limit (1 MB).",
                                size_bytes=size,
                            )
                        )
                        scan_note = "Hashed & path-checked only"

                self.file_records.append(
                    FileRecord(
                        path=rel_f,
                        location_type=location_type,
                        extension=ext,
                        size_bytes=size,
                        sha256=digest,
                        scanned_content=scanned_content,
                        scan_note=scan_note,
                        manifest_status=manifest_status,
                        is_hidden=is_hid,
                        extension_tier=ext_tier,
                    )
                )

    def _run_path_checks(
        self,
        rel_path: str,
        filename: str,
        ext: str,
        location_type: str,
        size: int,
        digest: str,
        is_hid: bool,
        hid_reason: str,
        editable: bool,
        container_path: Optional[str] = None,
    ) -> str:
        """Run extension whitelist, backup, hidden, report/PDF, key format, and test JSP checks.

        Returns extension_tier ('core' | 'approved_asset' | 'protected_component' | 'unapproved' | 'n/a').
        """
        ext_tier = "n/a"

        # 1. Public folder STRICT WHITELIST check (NO BLACKLISTING!)
        if location_type == "public":
            tier, ext_status, ext_msg = classify_public_extension(filename, self.policy)
            ext_tier = tier
            if ext_status == "FAIL":
                # Provide rich category context while ALWAYS grounded in the whitelist violation
                if ext in (".pdf",):
                    cat, rid, sev = "reports_pdf", "PUB-PDF-FORBIDDEN", "HIGH"
                    chk = [4, 14, 23]
                    ref = "YSP Ch. 5 & Sec. 10.2"
                    comp = COMPLIANCE_MAP["reports_pdf"]
                elif ext in (".jrxml", ".jasper"):
                    cat, rid, sev = "reports_pdf", "PUB-JRXML-FORBIDDEN", "HIGH"
                    chk = [4, 13, 23]
                    ref = "YSP Ch. 5 & Sec. 10.1"
                    comp = COMPLIANCE_MAP["reports_pdf"]
                elif ext in (".zip", ".tar", ".gz", ".tgz", ".war", ".ear", ".rar", ".7z", ".jar"):
                    cat, rid, sev = "ext_allowlist", "PUB-ARCHIVE-FORBIDDEN", "CRITICAL"
                    chk = [2, 4, 23]
                    ref = "YSP Sec. 4.4 & Ch. 5"
                    comp = COMPLIANCE_MAP["ext_allowlist"]
                elif ext in (".xml", ".properties", ".yml", ".yaml", ".conf", ".cfg", ".ini", ".env"):
                    cat, rid, sev = "ext_allowlist", "PUB-CONFIG-FORBIDDEN", "CRITICAL"
                    chk = [4, 6, 15, 23]
                    ref = "YSP Table 3-1, 4-1 & Ch. 5"
                    comp = COMPLIANCE_MAP["ext_allowlist"]
                elif ext in (".key", ".der", ".p12", ".pfx", ".jceks", ".jks", ".pem", ".crt", ".cer"):
                    cat, rid, sev = "ext_allowlist", "PUB-KEY-OR-CERT", "CRITICAL"
                    chk = [4, 11, 12]
                    ref = "YSP Ch. 5 & Ch. 9"
                    comp = COMPLIANCE_MAP["keys"]
                else:
                    cat, rid, sev = "ext_allowlist", "PUB-EXT-NOT-WHITELISTED", "HIGH"
                    chk = [2, 4, 5]
                    ref = "YSP Ch. 5 (Allow-List)"
                    comp = COMPLIANCE_MAP["ext_allowlist"]

                self._add_finding(
                    rule_id=rid,
                    category=cat,
                    severity=sev,
                    status="FAIL",
                    title=f"Unapproved file extension in public folder: '{filename}'",
                    description=ext_msg,
                    file_path=rel_path,
                    location_type=location_type,
                    editable=editable,
                    file_sha256=digest,
                    redacted_evidence=f"Extension='{ext or '(none)'}', size={size} bytes, location=PUBLIC",
                    remediation="Remove file from public folder. Only whitelisted extensions are permitted publicly. Move protected assets to WEB-INF/META-INF or secure storage outside webapps, or obtain CISO approval register entry.",
                    ysp_reference=ref,
                    compliance=comp,
                    container_path=container_path,
                    checklist_items=chk,
                    tags=["whitelist-violation", "public"],
                )
            elif ext_status == "NEEDS_REVIEW":
                self._add_finding(
                    rule_id="PUB-EXT-REGISTER-CHECK",
                    category="ext_allowlist",
                    severity="LOW",
                    status="NEEDS_REVIEW",
                    title=f"Public file extension pending approval register check: '{filename}'",
                    description=ext_msg,
                    file_path=rel_path,
                    location_type=location_type,
                    editable=editable,
                    file_sha256=digest,
                    redacted_evidence=f"Extension='{ext}', size={size} bytes",
                    remediation="Verify this extension is listed in the application's CISO-approved extension register (Nelby Joseph) or switch to approved core extensions.",
                    ysp_reference="YSP Sec. 5.5",
                    compliance=COMPLIANCE_MAP["ext_allowlist"],
                    container_path=container_path,
                    checklist_items=[4, 5],
                    tags=["extension-register", "public"],
                )
        elif location_type == "protected":
            ext_tier = "protected_component"
            prot_status, prot_sev, prot_msg = check_protected_unnecessary_ext(ext, filename, rel_path)
            if prot_status:
                is_rep = ext.lower() in (".jrxml", ".jasper")
                self._add_finding(
                    rule_id="PROT-REPORT-VERIFY" if is_rep else "PROT-UNNECESSARY-EXT",
                    category="reports_pdf" if is_rep else "backup_files",
                    severity=prot_sev,
                    status=prot_status,
                    title=(
                        f"Report template file in protected folder (confirm purpose): '{filename}'"
                        if is_rep
                        else f"Unnecessary file type in protected folder: '{filename}'"
                    ),
                    description=prot_msg,
                    file_path=rel_path,
                    location_type=location_type,
                    editable=editable,
                    file_sha256=digest,
                    redacted_evidence=f"Extension='{ext}', size={size} bytes, location=WEB-INF/META-INF",
                    remediation=(
                        "Confirm with the Delivery Team that this report file is required at runtime and stays inside a protected folder."
                        if is_rep
                        else "Remove this file from the package. Database scripts, logs, ZIP/WAR archives, CSV/PDF files, and source maps must not be deployed."
                    ),
                    ysp_reference="YSP Sec. 10.1" if is_rep else "YSP Sec. 4.4 & 4.5",
                    compliance=COMPLIANCE_MAP["reports_pdf" if is_rep else "backup_files"],
                    container_path=container_path,
                    checklist_items=[13] if is_rep else [1, 3],
                    tags=["protected-folder", "report" if is_rep else "unnecessary-file"],
                )
        else:
            ext_tier = "n/a"

        # 2. Backup, temporary & date-stamped file check (EVERYWHERE: public AND protected!)
        is_bak, bak_strength, bak_reason = check_backup_filename(rel_path)
        if is_bak:
            if bak_strength == "strong":
                if location_type == "public":
                    sev, status = "CRITICAL", "FAIL"
                    desc = (
                        f"{bak_reason} Because it is in a public folder, anyone with a browser can download it and read your code, SQL, or passwords (YSP Sec. 3.2)."
                    )
                else:
                    sev, status = "MEDIUM", "FAIL"
                    desc = (
                        f"{bak_reason} Even inside a protected folder ({location_type}), old backup or temporary files should never be deployed (YSP Table 17-1)."
                    )
                rid = "BAK-STRONG"
                title = f"Backup or temporary file found: '{filename}'"
                rem = "Delete this backup/temporary file from the package. Keep old versions in Git/version control only."
            elif bak_strength == "dated":
                sev = "MEDIUM" if location_type == "public" else "LOW"
                status = "NEEDS_REVIEW"
                desc = (
                    f"{bak_reason} Files with dates in the name are often forgotten backup copies. If this file is not actively needed, remove it before deployment."
                )
                rid = "BAK-DATED-NAME"
                title = f"Date found in file name (check if backup copy): '{filename}'"
                rem = "Check with the Delivery Team: if it is a backup copy, delete it. If it is genuinely needed by the app, confirm and keep a note in release evidence."
            else:
                sev = "MEDIUM" if location_type == "public" else "LOW"
                status = "NEEDS_REVIEW"
                desc = (
                    f"{bak_reason} Words like 'old', 'backup', 'copy', 'final', or 'prev' often mark leftover copies that should not go to Production."
                )
                rid = "BAK-INDICATOR"
                title = f"File name looks like an old or extra copy: '{filename}'"
                rem = "Confirm this file is truly needed in Production. If it is an old copy, remove it from the package."

            self._add_finding(
                rule_id=rid,
                category="backup_files",
                severity=sev,
                status=status,
                title=title,
                description=desc,
                file_path=rel_path,
                location_type=location_type,
                editable=editable,
                file_sha256=digest,
                redacted_evidence=bak_reason,
                remediation=rem,
                ysp_reference="YSP Sec. 3.2, 4.4, 4.5 & Table 17-1",
                compliance=COMPLIANCE_MAP["backup_files"],
                container_path=container_path,
                checklist_items=[3, 23],
                tags=["backup", bak_strength, location_type],
            )

        # 3. Hidden / VCS / OS metadata check
        if is_hid and location_type in ("public", "protected", "config"):
            # Skip WEB-INF/META-INF normal files
            is_vcs_or_env = any(
                k in rel_path.lower()
                for k in (".git/", ".svn/", ".hg/", ".env", ".htpasswd", ".htaccess", ".ds_store", "thumbs.db")
            )
            self._add_finding(
                rule_id="INT-HIDDEN-VCS" if is_vcs_or_env else "INT-HIDDEN-FILE",
                category="integrity",
                severity="HIGH" if (is_vcs_or_env and location_type == "public") else "MEDIUM",
                status="FAIL" if is_vcs_or_env else "NEEDS_REVIEW",
                title=f"Hidden/metadata/VCS item detected: '{rel_path}'",
                description=f"{hid_reason}. Version control folders, OS metadata, and hidden files must never ship in production packages.",
                file_path=rel_path,
                location_type=location_type,
                editable=editable,
                file_sha256=digest,
                redacted_evidence=hid_reason,
                remediation="Strip all hidden files, .git/.svn directories, .env files, and OS metadata from the build output.",
                ysp_reference="YSP Table 4-1 & Sec. 4.5",
                compliance=COMPLIANCE_MAP["integrity"],
                container_path=container_path,
                checklist_items=[1, 2],
                tags=["hidden", "vcs"],
            )

        # 4. Key / Certificate format & location checks (YSP Ch. 9)
        key_hit = check_key_file(rel_path, location_type)
        if key_hit and key_hit["rule_id"] not in ("KEY-CERT-PUBLIC",):
            # Avoid duplicate with PUB-KEY-OR-CERT unless it's prohibited format (.key/.der) or public keystore
            if location_type != "public" or key_hit["rule_id"] in ("KEY-PROHIBITED-FORMAT", "KEY-KEYSTORE-PUBLIC"):
                self._add_raw_hit(
                    key_hit, rel_path, location_type, editable=editable, file_sha256=digest, container_path=container_path
                )

        # 5. Test / diagnostic JSP page detection (YSP Table 5-2)
        if location_type == "public" and is_test_jsp_name(filename):
            self._add_finding(
                rule_id="CLIENT-TEST-PAGE",
                category="client_side",
                severity="HIGH",
                status="NEEDS_REVIEW",
                title=f"Possible test/diagnostic page in public folder: '{filename}'",
                description="Test, debug, info, or snoop pages can disclose environment variables, session data, or internal logic (YSP Table 3-3 & 5-2).",
                file_path=rel_path,
                location_type=location_type,
                editable=editable,
                file_sha256=digest,
                redacted_evidence=f"Filename matches diagnostic/test pattern: {filename}",
                remediation="Remove test/diagnostic pages from production builds, or confirm approved business purpose with Deployment Team Lead.",
                ysp_reference="YSP Table 3-3 & Table 5-2",
                compliance=COMPLIANCE_MAP["client_side"],
                container_path=container_path,
                checklist_items=[1, 4],
                tags=["test-page", "public"],
            )

        return ext_tier

    def _inspect_jar_bytes(self, jar_path: str, data: bytes, depth: int) -> None:
        if depth > self.policy.max_archive_depth:
            self.not_scanned.append(
                NotScannedRecord(
                    path=jar_path,
                    item_type="archive_entry",
                    reason_category="Depth Limit",
                    reason_detail=f"Nested JAR exceeds max archive depth ({self.policy.max_archive_depth}).",
                    size_bytes=len(data),
                )
            )
            return

        jar_filename = PurePosixPath(jar_path.replace("\\", "/")).name
        manifest_text = ""
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                if "META-INF/MANIFEST.MF" in zf.namelist():
                    mf_info = zf.getinfo("META-INF/MANIFEST.MF")
                    if mf_info.file_size <= 512 * 1024:
                        manifest_text = zf.read(mf_info).decode("utf-8", errors="replace")
        except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
            self.not_scanned.append(
                NotScannedRecord(
                    path=jar_path,
                    item_type="file",
                    reason_category="Corrupt/Unreadable",
                    reason_detail=f"Could not open JAR archive: {exc}",
                    size_bytes=len(data),
                )
            )
            return

        is_first_party = self.policy.is_first_party_jar(jar_filename, manifest_text)
        if is_first_party:
            self.jars_first_party += 1
        else:
            self.jars_third_party += 1

        self._inspect_zip_bytes(jar_path, data, depth=depth, is_jar=True, jar_is_first_party=is_first_party)

    def _inspect_zip_bytes(
        self,
        container_path: str,
        data: bytes,
        depth: int,
        is_jar: bool,
        jar_is_first_party: bool,
    ) -> None:
        if not is_jar:
            self.archives_inspected += 1
        try:
            zf = zipfile.ZipFile(io.BytesIO(data), "r")
        except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
            self.not_scanned.append(
                NotScannedRecord(
                    path=container_path,
                    item_type="archive_entry",
                    reason_category="Corrupt/Unreadable",
                    reason_detail=f"Invalid or unreadable ZIP/WAR/JAR archive: {exc}",
                    size_bytes=len(data),
                )
            )
            return

        with zf:
            infos = zf.infolist()
            if len(infos) > self.policy.max_archive_entries:
                self.not_scanned.append(
                    NotScannedRecord(
                        path=container_path,
                        item_type="archive_entry",
                        reason_category="Zip Bomb Guard",
                        reason_detail=f"Archive has {len(infos)} entries (exceeds limit of {self.policy.max_archive_entries}).",
                        size_bytes=len(data),
                    )
                )
                return

            for info in infos:
                if info.is_dir():
                    continue
                member_name = info.filename.replace("\\", "/")
                virtual_path = f"{container_path}!/{member_name}"

                # Zip Slip detection (YSP Sec. 4.3)
                if _is_unsafe_archive_path(member_name):
                    self._add_finding(
                        rule_id="INT-ZIP-SLIP",
                        category="integrity",
                        severity="CRITICAL",
                        status="FAIL",
                        title=f"Unsafe path traversal entry in archive: '{member_name}'",
                        description="Archive member contains absolute path or '..' traversal (Zip Slip vulnerability, YSP Sec. 4.3). Scanner did NOT extract to disk.",
                        file_path=virtual_path,
                        location_type="archive",
                        editable=True,
                        redacted_evidence=f"Unsafe entry: {member_name}",
                        remediation="REJECT package immediately. Investigate build pipeline tampering and notify CISO.",
                        ysp_reference="YSP Sec. 4.3",
                        compliance=COMPLIANCE_MAP["integrity"],
                        container_path=container_path,
                        checklist_items=[1],
                        tags=["zip-slip", "ciso-escalate"],
                    )
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="archive_entry",
                            reason_category="Zip Slip Guard",
                            reason_detail="Skipped unsafe path traversal entry (never extracted).",
                            size_bytes=info.file_size,
                            container_path=container_path,
                        )
                    )
                    continue

                # Encrypted zip member
                if info.flag_bits & 0x1:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="archive_entry",
                            reason_category="Encrypted/Protected",
                            reason_detail="Password-encrypted archive entry cannot be inspected automatically.",
                            size_bytes=info.file_size,
                            container_path=container_path,
                        )
                    )
                    continue

                # Zip bomb checks
                if info.file_size > self.policy.max_archive_entry_bytes:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="archive_entry",
                            reason_category="Size Limit",
                            reason_detail=f"Entry uncompressed size ({info.file_size} bytes) exceeds limit.",
                            size_bytes=info.file_size,
                            container_path=container_path,
                        )
                    )
                    continue

                if info.compress_size > 0 and info.file_size > 1024 * 1024:
                    ratio = info.file_size / info.compress_size
                    if ratio > self.policy.max_compression_ratio:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=virtual_path,
                                item_type="archive_entry",
                                reason_category="Zip Bomb Guard",
                                reason_detail=f"Suspicious compression ratio ({ratio:.1f}:1 > {self.policy.max_compression_ratio}:1).",
                                size_bytes=info.file_size,
                                container_path=container_path,
                            )
                        )
                        continue

                if self._total_uncompressed_read + info.file_size > self.policy.max_total_uncompressed_bytes:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="archive_entry",
                            reason_category="Zip Bomb Guard",
                            reason_detail="Total uncompressed inspection budget exceeded.",
                            size_bytes=info.file_size,
                            container_path=container_path,
                        )
                    )
                    continue

                # Classify member scope
                fname = PurePosixPath(member_name).name
                ext = get_effective_extension(fname)
                if is_jar:
                    loc_type = "jar_first_party" if jar_is_first_party else "jar_third_party"
                    editable = jar_is_first_party
                    self.jar_entries_inspected += 1
                else:
                    loc_type = self._classify_location(member_name)
                    editable = True

                # Skip bytecode quickly (don't even waste budget decompressing .class inside 3rd-party JARs)
                if ext == ".class":
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="archive_entry",
                            reason_category="Bytecode",
                            reason_detail="Compiled Java .class bytecode inside archive (not decompiled).",
                            size_bytes=info.file_size,
                            container_path=container_path,
                        )
                    )
                    continue

                # Check if interesting text / config / key / nested archive / backup / public asset
                is_text_candidate = ext in self.policy.text_ext_set() or fname.lower().endswith(("_backup", ".bak", ".old", ".orig", "~"))
                is_nested_jar = ext == ".jar" and self.policy.inspect_jars
                is_nested_arc = (ext in _ARCHIVE_EXTS or _is_tar_name(fname)) and self.policy.inspect_nested_archives
                is_key_or_store = ext in (".p12", ".pfx", ".jceks", ".jks", ".key", ".der", ".pem", ".crt", ".cer")

                # For non-JAR archives (WAR/ZIP patch), run full path/whitelist checks on EVERY member
                if not is_jar:
                    is_hid, hid_reason = is_hidden_path(member_name)
                    if is_text_candidate or is_nested_jar or is_nested_arc or is_key_or_store:
                        try:
                            member_bytes = zf.read(info)
                            self._total_uncompressed_read += len(member_bytes)
                            member_sha = _sha256_bytes(member_bytes)
                        except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                            self.not_scanned.append(
                                NotScannedRecord(
                                    path=virtual_path,
                                    item_type="archive_entry",
                                    reason_category="Corrupt/Unreadable",
                                    reason_detail=f"Failed reading archive member: {exc}",
                                    size_bytes=info.file_size,
                                    container_path=container_path,
                                )
                            )
                            continue
                    else:
                        # Still hash small entries for integrity completeness
                        member_bytes = b""
                        member_sha = ""
                        if info.file_size <= 5 * 1024 * 1024:
                            try:
                                member_bytes = zf.read(info)
                                self._total_uncompressed_read += len(member_bytes)
                                member_sha = _sha256_bytes(member_bytes)
                            except (RuntimeError, zipfile.BadZipFile, OSError):
                                pass

                    ext_tier = self._run_path_checks(
                        virtual_path, fname, ext, loc_type, info.file_size, member_sha, is_hid, hid_reason,
                        editable=True, container_path=container_path
                    )

                    scanned_content = False
                    scan_note = ""
                    if is_nested_jar and member_bytes:
                        self._inspect_jar_bytes(virtual_path, member_bytes, depth=depth + 1)
                        scanned_content = True
                        scan_note = "Nested JAR inspected in-memory"
                    elif is_nested_arc and member_bytes and depth + 1 <= self.policy.max_archive_depth:
                        if zipfile.is_zipfile(io.BytesIO(member_bytes)):
                            self._inspect_zip_bytes(virtual_path, member_bytes, depth=depth + 1, is_jar=False, jar_is_first_party=True)
                            scanned_content = True
                            scan_note = "Nested archive inspected in-memory"
                        elif _is_tar_name(fname):
                            self._inspect_tar_bytes(virtual_path, member_bytes, depth=depth + 1)
                            scanned_content = True
                            scan_note = "Nested tar inspected in-memory"
                    elif ext in (".p12", ".pfx", ".jceks", ".jks"):
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=virtual_path,
                                item_type="archive_entry",
                                reason_category="Encrypted/Protected",
                                reason_detail="Password-protected keystore inside archive (requires keytool verification).",
                                size_bytes=info.file_size,
                                container_path=container_path,
                            )
                        )
                        scan_note = "Format-checked (keystore protected)"
                    elif ext in _BINARY_ASSET_EXTS:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=virtual_path,
                                item_type="archive_entry",
                                reason_category="Binary Asset",
                                reason_detail="Binary media asset inside archive — extension & hash checked.",
                                size_bytes=info.file_size,
                                container_path=container_path,
                            )
                        )
                        scan_note = "Hashed & extension-checked (binary)"
                    elif is_text_candidate and member_bytes and info.file_size <= self.policy.max_file_size_bytes:
                        text = _decode_text_safe(member_bytes)
                        if text is not None:
                            scanned_content = True
                            scan_note = "Archive entry text-scanned"
                            hits = scan_text_content(
                                virtual_path, text, ext, loc_type, editable=True, policy=self.policy, container_path=container_path
                            )
                            for raw in hits:
                                self._add_raw_hit(raw, virtual_path, loc_type, editable=True, file_sha256=member_sha, container_path=container_path)
                            if self._baseline_root and ext in _CONFIG_EXTS:
                                self._diff_against_baseline(member_name, text)
                    self.file_records.append(
                        FileRecord(
                            path=virtual_path,
                            location_type=loc_type,
                            extension=ext,
                            size_bytes=info.file_size,
                            sha256=member_sha or "not-computed",
                            scanned_content=scanned_content,
                            scan_note=scan_note or "Metadata & path checked",
                            container_path=container_path,
                            is_hidden=is_hid,
                            extension_tier=ext_tier,
                        )
                    )
                else:
                    # Inside a JAR file: inspect config/properties/xml/yml/pem/key/nested jars/backup names!
                    is_bak, bak_strength, bak_reason = check_backup_filename(member_name)
                    if is_bak and bak_strength == "strong":
                        self._add_finding(
                            rule_id="BAK-JAR-FIRST" if jar_is_first_party else "JAR-BAK-FILE",
                            category="backup_files" if jar_is_first_party else "third_party_jar",
                            severity="MEDIUM" if jar_is_first_party else "LOW",
                            status="FAIL" if jar_is_first_party else "NEEDS_REVIEW",
                            title=f"Backup-named file inside {'first-party' if jar_is_first_party else 'third-party'} JAR: '{fname}'",
                            description=f"{bak_reason}.",
                            file_path=virtual_path,
                            location_type=loc_type,
                            editable=editable,
                            redacted_evidence=bak_reason,
                            remediation="Remove backup file from build." if jar_is_first_party else "Third-party JAR entry — verify benign/unused.",
                            ysp_reference="YSP Sec. 4.4",
                            compliance=COMPLIANCE_MAP["backup_files" if jar_is_first_party else "third_party_jar"],
                            container_path=container_path,
                            checklist_items=[3],
                            tags=["backup", "jar"] + ([] if jar_is_first_party else ["third-party-jar"]),
                        )

                    if is_key_or_store:
                        key_hit = check_key_file(virtual_path, loc_type)
                        if key_hit:
                            if not jar_is_first_party and not self.policy.fail_on_third_party_jar_private_key:
                                key_hit["category"] = "third_party_jar"
                                key_hit["status"] = "NEEDS_REVIEW"
                                key_hit["severity"] = "HIGH"
                                key_hit["title"] += " (third-party JAR)"
                            self._add_raw_hit(
                                key_hit, virtual_path, loc_type, editable=editable, container_path=container_path
                            )

                    if is_nested_jar and depth + 1 <= self.policy.max_archive_depth:
                        try:
                            member_bytes = zf.read(info)
                            self._total_uncompressed_read += len(member_bytes)
                            self._inspect_jar_bytes(virtual_path, member_bytes, depth=depth + 1)
                        except (RuntimeError, zipfile.BadZipFile, OSError):
                            pass
                        continue

                    if not is_text_candidate:
                        continue

                    # Inspect property / config / xml / yml / pem / js / jsp inside JAR!
                    if info.file_size > self.policy.max_file_size_bytes:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=virtual_path,
                                item_type="archive_entry",
                                reason_category="Size Limit",
                                reason_detail="JAR text entry exceeds max inspection size.",
                                size_bytes=info.file_size,
                                container_path=container_path,
                            )
                        )
                        continue
                    try:
                        member_bytes = zf.read(info)
                        self._total_uncompressed_read += len(member_bytes)
                    except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                        self.not_scanned.append(
                            NotScannedRecord(
                                path=virtual_path,
                                item_type="archive_entry",
                                reason_category="Corrupt/Unreadable",
                                reason_detail=f"Failed reading JAR member: {exc}",
                                size_bytes=info.file_size,
                                container_path=container_path,
                            )
                        )
                        continue

                    text = _decode_text_safe(member_bytes)
                    if text is None:
                        continue
                    member_sha = _sha256_bytes(member_bytes)
                    hits = scan_text_content(
                        virtual_path, text, ext, loc_type, editable=editable, policy=self.policy, container_path=container_path
                    )
                    if hits:
                        # Record file hash in file_records for audit traceability of flagged JAR entries
                        self.file_records.append(
                            FileRecord(
                                path=virtual_path,
                                location_type=loc_type,
                                extension=ext,
                                size_bytes=info.file_size,
                                sha256=member_sha,
                                scanned_content=True,
                                scan_note=f"JAR entry scanned ({len(hits)} finding(s))",
                                container_path=container_path,
                                extension_tier="protected_component",
                            )
                        )
                    for raw in hits:
                        self._add_raw_hit(
                            raw, virtual_path, loc_type, editable=editable, file_sha256=member_sha, container_path=container_path
                        )

    def _inspect_tar_bytes(self, container_path: str, data: bytes, depth: int) -> None:
        self.archives_inspected += 1
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        except (tarfile.TarError, OSError) as exc:
            self.not_scanned.append(
                NotScannedRecord(
                    path=container_path,
                    item_type="archive_entry",
                    reason_category="Corrupt/Unreadable",
                    reason_detail=f"Invalid or unreadable TAR archive: {exc}",
                    size_bytes=len(data),
                )
            )
            return

        with tf:
            members = tf.getmembers()
            if len(members) > self.policy.max_archive_entries:
                self.not_scanned.append(
                    NotScannedRecord(
                        path=container_path,
                        item_type="archive_entry",
                        reason_category="Zip Bomb Guard",
                        reason_detail=f"TAR archive has {len(members)} entries (exceeds limit).",
                        size_bytes=len(data),
                    )
                )
                return

            for m in members:
                if m.isdir():
                    continue
                member_name = m.name.replace("\\", "/")
                virtual_path = f"{container_path}!/{member_name}"

                if _is_unsafe_archive_path(member_name):
                    self._add_finding(
                        rule_id="INT-ZIP-SLIP",
                        category="integrity",
                        severity="CRITICAL",
                        status="FAIL",
                        title=f"Unsafe path traversal entry in tar archive: '{member_name}'",
                        description="TAR member contains absolute path or '..' traversal.",
                        file_path=virtual_path,
                        location_type="archive",
                        editable=True,
                        redacted_evidence=f"Unsafe entry: {member_name}",
                        remediation="REJECT package immediately.",
                        ysp_reference="YSP Sec. 4.3",
                        compliance=COMPLIANCE_MAP["integrity"],
                        container_path=container_path,
                        checklist_items=[1],
                        tags=["zip-slip", "ciso-escalate"],
                    )
                    continue

                if m.issym() or m.islnk():
                    self._add_finding(
                        rule_id="INT-SYMLINK",
                        category="integrity",
                        severity="HIGH",
                        status="FAIL",
                        title=f"Symbolic/hard link inside tar archive: '{member_name}'",
                        description="Links inside deployment archives can escape staging/web root.",
                        file_path=virtual_path,
                        location_type="archive",
                        editable=True,
                        redacted_evidence=f"Link target={m.linkname}",
                        remediation="Remove links from deployment archive.",
                        ysp_reference="YSP Sec. 4.5",
                        compliance=COMPLIANCE_MAP["integrity"],
                        container_path=container_path,
                        checklist_items=[1, 22],
                        tags=["symlink"],
                    )
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="symlink",
                            reason_category="Symlink",
                            reason_detail="Link entry inside TAR archive not followed.",
                            container_path=container_path,
                        )
                    )
                    continue

                if not m.isfile():
                    continue

                fname = PurePosixPath(member_name).name
                ext = get_effective_extension(fname)
                loc_type = self._classify_location(member_name)
                is_hid, hid_reason = is_hidden_path(member_name)
                if m.size > self.policy.max_archive_entry_bytes:
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="archive_entry",
                            reason_category="Size Limit",
                            reason_detail="TAR member exceeds max archive entry size.",
                            size_bytes=m.size,
                            container_path=container_path,
                        )
                    )
                    continue

                fobj = tf.extractfile(m)
                raw_bytes = fobj.read() if fobj else b""
                self._total_uncompressed_read += len(raw_bytes)
                digest = _sha256_bytes(raw_bytes) if raw_bytes else ""
                ext_tier = self._run_path_checks(
                    virtual_path, fname, ext, loc_type, m.size, digest, is_hid, hid_reason,
                    editable=True, container_path=container_path
                )

                scanned_content = False
                scan_note = "Metadata & path checked"
                if ext == ".jar" and self.policy.inspect_jars and depth + 1 <= self.policy.max_archive_depth:
                    self._inspect_jar_bytes(virtual_path, raw_bytes, depth=depth + 1)
                    scanned_content = True
                    scan_note = "Nested JAR inspected in-memory"
                elif ext == ".class":
                    self.not_scanned.append(
                        NotScannedRecord(
                            path=virtual_path,
                            item_type="archive_entry",
                            reason_category="Bytecode",
                            reason_detail="Compiled Java .class bytecode not decompiled.",
                            size_bytes=m.size,
                            container_path=container_path,
                        )
                    )
                elif ext in self.policy.text_ext_set() and m.size <= self.policy.max_file_size_bytes:
                    text = _decode_text_safe(raw_bytes)
                    if text is not None:
                        scanned_content = True
                        scan_note = "TAR entry text-scanned"
                        hits = scan_text_content(
                            virtual_path, text, ext, loc_type, editable=True, policy=self.policy, container_path=container_path
                        )
                        for raw in hits:
                            self._add_raw_hit(raw, virtual_path, loc_type, editable=True, file_sha256=digest, container_path=container_path)

                self.file_records.append(
                    FileRecord(
                        path=virtual_path,
                        location_type=loc_type,
                        extension=ext,
                        size_bytes=m.size,
                        sha256=digest or "not-computed",
                        scanned_content=scanned_content,
                        scan_note=scan_note,
                        container_path=container_path,
                        is_hidden=is_hid,
                        extension_tier=ext_tier,
                    )
                )

    def _check_hex32_reuse(self) -> None:
        """Detect reuse of identical 32-hex values across parameters/files (YSP Sec. 7.3)."""
        for fp, occurrences in self._hex32_fingerprints.items():
            distinct_locs = {(p, k) for p, k, _ in occurrences}
            if len(distinct_locs) < 2:
                continue
            editable_occs = [(p, k) for p, k, lt in occurrences if lt != "jar_third_party"]
            if not editable_occs:
                continue
            summary = ", ".join(f"{p} ({k})" for p, k in sorted(set(editable_occs))[:5])
            self._add_finding(
                rule_id="SEC-HEX32-REUSE",
                category="hex32",
                severity="HIGH",
                status="FAIL",
                title=f"Reused 32-hex credential value detected across {len(distinct_locs)} locations",
                description=(
                    "The exact same 32-character hexadecimal value (matched via irreversible SHA-256 fingerprint) "
                    "is reused across multiple parameters or files. Per YSP Sec. 7.3, reuse indicates shared secrets or keys "
                    "and must be stopped and reported."
                ),
                file_path=editable_occs[0][0],
                location_type="config",
                editable=True,
                redacted_evidence=f"Fingerprint fp={fp} reused in: {summary}",
                remediation="Stop deployment. Report to Nelby Joseph and request IT/KMU to provision unique protected values per parameter/environment.",
                ysp_reference="YSP Sec. 7.3 (Reuse Test)",
                compliance=COMPLIANCE_MAP["hex32"],
                fingerprint=fp,
                checklist_items=[9, 10, 17],
                tags=["hex32-reuse", "ciso-escalate"],
            )

    def _check_manifest_entry(self, rel_path: str, sha256: str) -> str:
        if not self._manifest_map:
            return "N/A"
        norm = rel_path.replace("\\", "/").lstrip("./")
        expected = self._manifest_map.get(norm)
        if expected is None:
            return "UNLISTED"
        self._manifest_seen.add(norm)
        if expected == sha256.lower():
            return "MATCH"
        self._add_finding(
            rule_id="INT-MANIFEST-MISMATCH",
            category="integrity",
            severity="CRITICAL",
            status="FAIL",
            title=f"SHA-256 manifest mismatch for '{norm}'",
            description="Actual SHA-256 digest does not match the Delivery Team manifest. Per YSP Sec. 4.3, a hash mismatch is treated as a security issue.",
            file_path=norm,
            location_type=self._classify_location(norm),
            editable=True,
            file_sha256=sha256,
            redacted_evidence=f"Expected={expected[:16]}... Actual={sha256[:16]}...",
            remediation="Stop deployment immediately. Re-verify package source with Delivery Team and report possible tampering.",
            ysp_reference="YSP Sec. 4.3",
            compliance=COMPLIANCE_MAP["integrity"],
            checklist_items=[1, 24],
            tags=["manifest-mismatch", "ciso-escalate"],
        )
        return "MISMATCH"

    def _finalize_manifest(self) -> None:
        if not self.manifest_path:
            self.manifest_details = {"status": "Not Provided", "matched": 0, "mismatched": 0, "missing": 0, "unlisted": 0}
            return
        missing = sorted(set(self._manifest_map.keys()) - self._manifest_seen)
        for mpath in missing:
            self._add_finding(
                rule_id="INT-MANIFEST-MISSING",
                category="integrity",
                severity="HIGH",
                status="FAIL",
                title=f"File listed in SHA-256 manifest is missing: '{mpath}'",
                description="A file declared in the Delivery Team manifest was not found in the package.",
                file_path=mpath,
                location_type="archive",
                editable=True,
                redacted_evidence=f"Expected SHA-256={self._manifest_map[mpath][:16]}...",
                remediation="Verify complete package delivery before proceeding.",
                ysp_reference="YSP Sec. 4.3",
                compliance=COMPLIANCE_MAP["integrity"],
                checklist_items=[1],
                tags=["manifest-missing"],
            )
        matched = sum(1 for r in self.file_records if r.manifest_status == "MATCH")
        mismatched = sum(1 for r in self.file_records if r.manifest_status == "MISMATCH")
        unlisted = sum(1 for r in self.file_records if r.manifest_status == "UNLISTED")
        status = "VERIFIED" if (mismatched == 0 and len(missing) == 0) else "FAILED"
        self.manifest_details = {
            "status": status,
            "manifest_file": self.manifest_path,
            "matched": matched,
            "mismatched": mismatched,
            "missing": len(missing),
            "missing_files": missing,
            "unlisted": unlisted,
        }

    def _diff_against_baseline(self, rel_path: str, new_text: str) -> None:
        if not self._baseline_root or not self._baseline_root.is_dir():
            return
        candidate = self._baseline_root / rel_path
        if not candidate.exists() or not candidate.is_file():
            return
        try:
            old_text = _decode_text_safe(candidate.read_bytes()) or ""
        except OSError:
            return
        old_lines = old_text.splitlines()
        new_lines = new_text.splitlines()
        raw_diff = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"baseline/{rel_path}",
                tofile=f"package/{rel_path}",
                lineterm="",
                n=2,
            )
        )
        if not raw_diff:
            return
        redacted_diff = [redact_line(line) for line in raw_diff[:200]]
        added = sum(1 for l in raw_diff if l.startswith("+") and not l.startswith("+++"))
        removed = sum(1 for l in raw_diff if l.startswith("-") and not l.startswith("---"))
        self.config_diffs.append(
            ConfigDiffRecord(
                file_path=rel_path,
                baseline_path=str(candidate),
                added_lines=added,
                removed_lines=removed,
                diff_lines=redacted_diff,
            )
        )

    def _append_standard_not_scanned_notes(self) -> None:
        """Honestly document controls that static package scanning CANNOT verify alone."""
        static_limits = [
            (
                "Post-Deployment HTTP Accessibility Probes",
                "post_deploy_check",
                "Out of Static Scope",
                "Live HTTP 404/403 verification (e.g., WEB-INF/web.xml, META-INF/context.xml, .bak, .git/HEAD) must be run after deployment against the production URL (YSP Sec. 14.1).",
            ),
            (
                "Runtime-Generated Files & Upload Folders",
                "runtime_check",
                "Out of Static Scope",
                "Files created dynamically during app execution (uploads, reports, temp files, logs) require post-smoke-test `find -newer` check & Wazuh FIM monitoring (YSP Ch. 11).",
            ),
            (
                "Filesystem Ownership & Permissions",
                "post_deploy_check",
                "Out of Static Scope",
                "Target Oracle Linux permissions (600/640 for keystores, read-only web root for Tomcat account) cannot be determined from a static Windows/archive scan (YSP Sec. 9.4 & Table 12-1).",
            ),
            (
                "IT/KMU Credential Provenance & Approved Encryption Mechanism",
                "post_deploy_check",
                "Out of Static Scope",
                "Static analysis cannot prove whether a valid-looking ciphertext was generated by IT/KMU (vs. Delivery Team). Human attestation with IT/KMU is mandatory (YSP Ch. 7 & 8).",
            ),
        ]
        for path, itype, rcat, detail in static_limits:
            self.not_scanned.append(
                NotScannedRecord(path=path, item_type=itype, reason_category=rcat, reason_detail=detail)
            )
