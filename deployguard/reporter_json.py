"""JSON and CSV report writers for YSP DeployGuard."""

import csv
import json
from pathlib import Path

from .models import ScanReport


def write_json_report(report: ScanReport, output_path: str) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        json.dump(report.to_dict(), fh, indent=2, ensure_ascii=False)
    return out


def write_findings_csv(report: ScanReport, output_path: str) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "id",
        "status",
        "severity",
        "category",
        "rule_id",
        "scope",
        "editable",
        "title",
        "file_path",
        "line_number",
        "parameter_name",
        "redacted_evidence",
        "ysp_reference",
        "remediation",
        "container_path",
        "fingerprint",
    ]
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in list(report.findings) + list(report.suppressed_findings):
            writer.writerow(
                {
                    "id": f.id,
                    "status": f.status,
                    "severity": f.severity,
                    "category": f.category,
                    "rule_id": f.rule_id,
                    "scope": f.location_type,
                    "editable": "YES" if f.editable else "NO (3rd-party JAR)",
                    "title": f.title,
                    "file_path": f.file_path,
                    "line_number": f.line_number or "",
                    "parameter_name": f.parameter_name or "",
                    "redacted_evidence": f.redacted_evidence,
                    "ysp_reference": f.ysp_reference,
                    "remediation": f.remediation,
                    "container_path": f.container_path or "",
                    "fingerprint": f.fingerprint or "",
                }
            )
    return out


def write_hashes_csv(report: ScanReport, output_path: str) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "path",
        "location_type",
        "extension",
        "extension_tier",
        "size_bytes",
        "sha256",
        "manifest_status",
        "scanned_content",
        "scan_note",
        "container_path",
    ]
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in report.file_records:
            writer.writerow(
                {
                    "path": r.path,
                    "location_type": r.location_type,
                    "extension": r.extension or "(none)",
                    "extension_tier": r.extension_tier,
                    "size_bytes": r.size_bytes,
                    "sha256": r.sha256,
                    "manifest_status": r.manifest_status,
                    "scanned_content": "YES" if r.scanned_content else "NO",
                    "scan_note": r.scan_note,
                    "container_path": r.container_path or "",
                }
            )
    return out
