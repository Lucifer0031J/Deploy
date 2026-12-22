"""UpGuard-inspired, self-contained offline HTML report generator for YSP DeployGuard."""

import html
import json
import math
from pathlib import Path
from typing import Dict, List

from .models import ScanReport


def _esc(val: object) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _fmt_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KB"
    if num < 1024 * 1024 * 1024:
        return f"{num / (1024 * 1024):.2f} MB"
    return f"{num / (1024 * 1024 * 1024):.2f} GB"


def _score_color(score: int) -> str:
    if score >= 90:
        return "#059669"  # emerald-600
    if score >= 80:
        return "#16A34A"  # green-600
    if score >= 70:
        return "#D97706"  # amber-600
    if score >= 60:
        return "#EA580C"  # orange-600
    return "#DC2626"  # red-600


def _decision_style(decision: str) -> Dict[str, str]:
    if decision == "READY TO DEPLOY":
        return {"bg": "#ECFDF5", "border": "#10B981", "text": "#065F46", "badge": "#059669", "icon": "&#10003;"}
    if decision == "NEEDS REVIEW":
        return {"bg": "#FFFBEB", "border": "#F59E0B", "text": "#92400E", "badge": "#D97706", "icon": "!"}
    return {"bg": "#FEF2F2", "border": "#EF4444", "text": "#991B1B", "badge": "#DC2626", "icon": "&#10005;"}


def _status_badge(status: str) -> str:
    st = status.upper()
    if st in ("PASS", "ALLOW", "MATCH", "VERIFIED"):
        cls = "pill-pass"
    elif st in ("FAIL", "MISMATCH", "FAILED"):
        cls = "pill-fail"
    elif st in ("NEEDS REVIEW", "NEEDS_REVIEW", "MANUAL VERIFICATION", "UNLISTED"):
        cls = "pill-review"
    elif st == "SUPPRESSED":
        cls = "pill-supp"
    else:
        cls = "pill-na"
    return f'<span class="pill {cls}">{_esc(status.replace("_", " "))}</span>'


def _sev_badge(severity: str) -> str:
    sev = severity.upper()
    return f'<span class="sev sev-{sev.lower()}">{_esc(sev)}</span>'


def _svg_score_ring(score: int, grade: str) -> str:
    r = 52
    circ = 2 * math.pi * r
    offset = circ * (1 - max(0, min(100, score)) / 100.0)
    color = _score_color(score)
    return f"""
    <svg class="score-ring" viewBox="0 0 130 130" width="130" height="130" aria-label="Security Posture Score {score}">
      <circle cx="65" cy="65" r="{r}" fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="11"/>
      <circle cx="65" cy="65" r="{r}" fill="none" stroke="{color}" stroke-width="11"
        stroke-linecap="round" stroke-dasharray="{circ:.2f}" stroke-dashoffset="{offset:.2f}"
        transform="rotate(-90 65 65)"/>
      <text x="65" y="60" text-anchor="middle" fill="#FFFFFF" font-size="30" font-weight="800" font-family="system-ui,-apple-system,sans-serif">{score}</text>
      <text x="65" y="80" text-anchor="middle" fill="#CBD5E1" font-size="11" font-weight="600" letter-spacing="0.06em" font-family="system-ui,-apple-system,sans-serif">GRADE {grade}</text>
      <text x="65" y="96" text-anchor="middle" fill="#94A3B8" font-size="9" font-family="system-ui,-apple-system,sans-serif">/ 100</text>
    </svg>"""


def _svg_severity_bars(sev_counts: Dict[str, int]) -> str:
    order = [("CRITICAL", "#DC2626"), ("HIGH", "#EA580C"), ("MEDIUM", "#D97706"), ("LOW", "#2563EB"), ("INFO", "#64748B")]
    max_val = max([sev_counts.get(k, 0) for k, _ in order] + [1])
    rows = []
    for k, color in order:
        val = sev_counts.get(k, 0)
        pct = (val / max_val) * 100 if val > 0 else 0
        rows.append(f"""
        <div class="bar-row">
          <div class="bar-label">{k}</div>
          <div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:{color};"></div></div>
          <div class="bar-count">{val}</div>
        </div>""")
    return "\n".join(rows)


def _svg_coverage_donut(content_scanned: int, metadata_only: int, not_scanned_files: int) -> str:
    total = max(1, content_scanned + metadata_only + not_scanned_files)
    # Show proportion of content-scanned vs metadata-only vs skipped
    r = 42
    circ = 2 * math.pi * r
    seg1 = circ * (content_scanned / total)
    seg2 = circ * (metadata_only / total)
    seg3 = circ * (not_scanned_files / total)
    pct_scanned = int(round((content_scanned / max(1, content_scanned + metadata_only)) * 100))
    return f"""
    <div class="donut-wrap">
      <svg viewBox="0 0 110 110" width="110" height="110" aria-label="Scan coverage">
        <circle cx="55" cy="55" r="{r}" fill="none" stroke="#E2E8F0" stroke-width="14"/>
        <circle cx="55" cy="55" r="{r}" fill="none" stroke="#2563EB" stroke-width="14"
          stroke-dasharray="{seg1:.2f} {circ:.2f}" stroke-dashoffset="0" transform="rotate(-90 55 55)"/>
        <circle cx="55" cy="55" r="{r}" fill="none" stroke="#F59E0B" stroke-width="14"
          stroke-dasharray="{seg2:.2f} {circ:.2f}" stroke-dashoffset="{-seg1:.2f}" transform="rotate(-90 55 55)"/>
        <circle cx="55" cy="55" r="{r}" fill="none" stroke="#94A3B8" stroke-width="14"
          stroke-dasharray="{seg3:.2f} {circ:.2f}" stroke-dashoffset="{-(seg1 + seg2):.2f}" transform="rotate(-90 55 55)"/>
        <text x="55" y="54" text-anchor="middle" fill="#0F172A" font-size="18" font-weight="800" font-family="system-ui,sans-serif">{pct_scanned}%</text>
        <text x="55" y="69" text-anchor="middle" fill="#64748B" font-size="8.5" font-weight="600" font-family="system-ui,sans-serif">TEXT SCANNED</text>
      </svg>
      <div class="donut-legend">
        <div><span class="dot" style="background:#2563EB"></span>Full Content Scanned: <strong>{content_scanned}</strong></div>
        <div><span class="dot" style="background:#F59E0B"></span>Hashed / Path-Checked Only: <strong>{metadata_only}</strong></div>
        <div><span class="dot" style="background:#94A3B8"></span>Not Content-Scanned Items: <strong>{not_scanned_files}</strong></div>
      </div>
    </div>"""


def render_html_report(report: ScanReport) -> str:
    s = report.summary
    ds = _decision_style(s.decision)

    # Category scorecard rows
    cat_rows_html: List[str] = []
    cat_options_html: List[str] = ['<option value="ALL">All Categories</option>']
    for c in report.categories:
        cat_options_html.append(f'<option value="{_esc(c.key)}">{_esc(c.name)}</option>')
        sc_color = _score_color(c.score) if c.status != "N/A" else "#94A3B8"
        crit = c.severity_counts.get("CRITICAL", 0)
        high = c.severity_counts.get("HIGH", 0)
        med = c.severity_counts.get("MEDIUM", 0)
        low = c.severity_counts.get("LOW", 0)
        micro = (
            f'<span class="mb mb-c" title="Critical">{crit}C</span>'
            f'<span class="mb mb-h" title="High">{high}H</span>'
            f'<span class="mb mb-m" title="Medium">{med}M</span>'
            f'<span class="mb mb-l" title="Low">{low}L</span>'
        )
        cat_rows_html.append(f"""
        <tr>
          <td>
            <div class="cat-name">{_esc(c.name)}</div>
            <div class="cat-desc">{_esc(c.description)}</div>
          </td>
          <td class="nowrap">{_status_badge(c.status)}</td>
          <td class="score-cell">
            <div class="mini-score-wrap">
              <div class="mini-track"><div class="mini-fill" style="width:{c.score}%;background:{sc_color}"></div></div>
              <span class="mini-num">{'N/A' if c.status == 'N/A' else c.score}</span>
            </div>
          </td>
          <td class="nowrap">{micro}</td>
          <td class="muted nowrap">{_esc(c.ysp_reference)}</td>
          <td class="center muted">{c.suppressed_count if c.suppressed_count else '-'}</td>
        </tr>""")

    # Findings rows (active + suppressed rendered with data attributes for instant JS filtering)
    all_findings = list(report.findings) + list(report.suppressed_findings)
    finding_rows_html: List[str] = []
    for f in all_findings:
        scope_label = (
            "Public Folder"
            if f.location_type == "public"
            else (
                "Protected (WEB-INF/META-INF)"
                if f.location_type == "protected"
                else (
                    "First-Party JAR (Editable)"
                    if f.location_type == "jar_first_party"
                    else (
                        "Third-Party JAR (Read-Only)"
                        if f.location_type == "jar_third_party"
                        else f.location_type.title()
                    )
                )
            )
        )
        scope_cls = "scope-tp" if not f.editable else ("scope-pub" if f.location_type == "public" else "scope-ed")
        comp_pills = " ".join(
            f'<span class="comp-tag">{_esc(k)}: {_esc(v)}</span>' for k, v in (f.compliance or {}).items()
        )
        supp_block = ""
        if f.suppression_info:
            si = f.suppression_info
            supp_block = f"""
            <div class="detail-box detail-supp">
              <strong>Approved Exception:</strong> Ref <code>{_esc(si.get('approval_ref'))}</code> &middot;
              Approved by <strong>{_esc(si.get('approved_by'))}</strong>
              {f" &middot; Expires: {_esc(si.get('expires_on'))}" if si.get('expires_on') else ""}
              <br>Reason: {_esc(si.get('reason'))}
            </div>"""
        loc_line = f"{_esc(f.file_path)}{f':{f.line_number}' if f.line_number else ''}"
        search_blob = " ".join(
            [f.id, f.rule_id, f.title, f.file_path, f.category, f.severity, f.status, f.parameter_name or "", f.redacted_evidence]
        ).lower()
        finding_rows_html.append(f"""
        <tr class="finding-row"
            data-status="{_esc(f.status)}"
            data-severity="{_esc(f.severity)}"
            data-category="{_esc(f.category)}"
            data-editable="{'true' if f.editable else 'false'}"
            data-search="{_esc(search_blob)}"
            onclick="toggleFindingDetail('{_esc(f.id)}')">
          <td class="nowrap mono id-cell"><span class="chev" id="chev-{_esc(f.id)}">&#9656;</span>{_esc(f.id)}</td>
          <td class="nowrap">{_sev_badge(f.severity)}</td>
          <td class="nowrap">{_status_badge(f.status)}</td>
          <td>
            <div class="f-title">{_esc(f.title)}</div>
            <div class="f-path mono">{loc_line}</div>
          </td>
          <td class="nowrap"><span class="scope-pill {scope_cls}">{_esc(scope_label)}</span></td>
          <td class="nowrap muted mono">{_esc(f.rule_id)}</td>
        </tr>
        <tr class="finding-detail-row" id="detail-{_esc(f.id)}" style="display:none;">
          <td colspan="6">
            <div class="detail-panel">
              <div class="detail-grid">
                <div>
                  <div class="d-label">Description</div>
                  <p class="d-text">{_esc(f.description)}</p>
                  <div class="d-label">Redacted Evidence (Secrets Never Displayed)</div>
                  <pre class="d-code">{_esc(f.redacted_evidence or 'No snippet recorded.')}</pre>
                  {supp_block}
                </div>
                <div>
                  <div class="d-label">Recommended Remediation</div>
                  <p class="d-text">{_esc(f.remediation)}</p>
                  <div class="d-meta-row">
                    <div><span class="d-label-inline">YSP Reference:</span> <strong>{_esc(f.ysp_reference)}</strong></div>
                    <div><span class="d-label-inline">Ownership:</span> <strong>{'Your Team (Editable)' if f.editable else 'Third-Party JAR (Cannot Edit Directly)'}</strong></div>
                    {f'<div><span class="d-label-inline">Parameter:</span> <code>{_esc(f.parameter_name)}</code></div>' if f.parameter_name else ''}
                    {f'<div><span class="d-label-inline">Checklist Items:</span> {", ".join("#" + str(n) for n in f.checklist_items)}</div>' if f.checklist_items else ''}
                  </div>
                  <div class="comp-wrap">{comp_pills}</div>
                </div>
              </div>
            </div>
          </td>
        </tr>""")

    # Scanned inventory summary by scope
    scanned_content_records = [r for r in report.file_records if r.scanned_content and not r.container_path]
    scanned_nested_records = [r for r in report.file_records if r.scanned_content and r.container_path]
    scanned_pub_allowed = [r for r in report.file_records if r.location_type == "public" and r.extension_tier in ("core", "approved_asset")]
    scanned_pub_flagged = [r for r in report.file_records if r.location_type == "public" and r.extension_tier == "unapproved"]

    # Not-scanned summary & table rows
    ns_summary_pills = " ".join(
        f'<span class="ns-chip">{_esc(k)}: <strong>{v}</strong></span>'
        for k, v in report.not_scanned_breakdown.items()
    )
    ns_rows_html = []
    for n in report.not_scanned[:500]:
        ns_rows_html.append(f"""
        <tr>
          <td class="mono f-path-ns">{_esc(n.path)}</td>
          <td class="nowrap"><span class="ns-cat">{_esc(n.reason_category)}</span></td>
          <td class="nowrap muted">{_esc(n.item_type.replace('_', ' ').title())}</td>
          <td class="nowrap muted">{_fmt_bytes(n.size_bytes) if n.size_bytes else '-'}</td>
          <td class="muted">{_esc(n.reason_detail)}</td>
        </tr>""")
    ns_truncated_note = ""
    if len(report.not_scanned) > 500:
        ns_truncated_note = (
            f'<div class="info-note">Showing first 500 of {len(report.not_scanned)} not-scanned entries in HTML. '
            f'Download the JSON report for the complete list.</div>'
        )

    # Checklist rows (YSP Table 14-1)
    chk_rows_html = []
    for item in report.checklist:
        chk_rows_html.append(f"""
        <tr>
          <td class="center muted mono">{item.no}</td>
          <td><strong>{_esc(item.item)}</strong></td>
          <td class="muted">{_esc(item.expected)}</td>
          <td class="nowrap">{_status_badge(item.status)}</td>
          <td class="muted">{_esc(item.evidence_ref)}</td>
        </tr>""")

    # Public extension chips
    core_chips = " ".join(f'<span class="ext-chip ext-core">{_esc(e)}</span>' for e in report.allowed_core_extensions)
    asset_cls = "ext-asset-review" if report.policy_profile == "strict-ciso" else "ext-asset"
    asset_chips = " ".join(f'<span class="ext-chip {asset_cls}">{_esc(e)}</span>' for e in report.allowed_asset_extensions)

    # Observed extensions bar
    ext_obs_html = " ".join(
        f'<span class="ext-obs">{_esc(ext)}: <strong>{cnt}</strong></span>'
        for ext, cnt in list(report.extension_breakdown.items())[:24]
    )

    # Config diffs section (optional)
    diff_section_html = ""
    if report.config_diffs:
        diff_cards = []
        for d in report.config_diffs:
            lines_html = []
            for ln in d.diff_lines:
                cls = "diff-add" if ln.startswith("+") and not ln.startswith("+++") else (
                    "diff-del" if ln.startswith("-") and not ln.startswith("---") else (
                        "diff-hdr" if ln.startswith("@@") or ln.startswith("---") or ln.startswith("+++") else ""
                    )
                )
                lines_html.append(f'<div class="{cls}">{_esc(ln)}</div>')
            diff_cards.append(f"""
            <details class="sub-details">
              <summary class="sub-summary">
                <span class="mono">{_esc(d.file_path)}</span>
                <span class="diff-stats"><span class="diff-s-add">+{d.added_lines}</span> <span class="diff-s-del">-{d.removed_lines}</span></span>
              </summary>
              <div class="diff-body">{''.join(lines_html)}</div>
            </details>""")
        diff_section_html = f"""
        <section class="card">
          <div class="section-head">
            <div>
              <h2>Configuration Baseline Diff (Secrets Redacted)</h2>
              <p class="section-sub">Line-by-line comparison against production baseline (YSP Sec. 6.6). Any undeclared change requires review.</p>
            </div>
          </div>
          {''.join(diff_cards)}
        </section>"""

    # Hashes dropdown rows (Separate collapsible dropdown section below!)
    hash_rows_html = []
    for r in report.file_records:
        scope_short = r.location_type.replace("_", " ").title()
        ms_badge = _status_badge(r.manifest_status) if r.manifest_status != "N/A" else '<span class="muted">N/A</span>'
        hash_rows_html.append(f"""
        <tr class="hash-row" data-scope="{_esc(r.location_type)}" data-search="{_esc((r.path + ' ' + r.sha256 + ' ' + r.location_type).lower())}">
          <td class="mono h-path">{_esc(r.path)}</td>
          <td class="nowrap muted">{_esc(scope_short)}</td>
          <td class="nowrap muted">{_fmt_bytes(r.size_bytes)}</td>
          <td class="mono h-sha">
            <span title="{_esc(r.sha256)}">{_esc(r.sha256)}</span>
            <button type="button" class="copy-btn" onclick="copyText('{_esc(r.sha256)}', this)" title="Copy SHA-256">Copy</button>
          </td>
          <td class="nowrap">{ms_badge}</td>
        </tr>""")

    # Warnings banner (e.g., expired exceptions)
    warnings_html = ""
    if report.warnings:
        w_items = "".join(f"<li>{_esc(w)}</li>" for w in report.warnings)
        warnings_html = f'<div class="warn-banner"><strong>Scanner Warnings:</strong><ul>{w_items}</ul></div>'

    # Embed compact JSON for zero-server client-side downloads (JSON/CSV)
    embedded_json = json.dumps(report.to_dict(), ensure_ascii=False).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>YSP DeployGuard Report — {_esc(report.app_name)} ({_esc(report.deployment_ref)})</title>
<style>
  :root {{
    --bg: #F1F5F9;
    --surface: #FFFFFF;
    --border: #E2E8F0;
    --text: #0F172A;
    --muted: #64748B;
    --navy: #0B1220;
    --navy-2: #172554;
    --accent: #F59E0B;
    --blue: #2563EB;
    --green: #059669;
    --amber: #D97706;
    --red: #DC2626;
    --radius: 12px;
    --shadow: 0 1px 3px rgba(15,23,42,.06), 0 1px 2px rgba(15,23,42,.04);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    font-size: 13.5px;
    line-height: 1.5;
  }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace; font-size: 12px; }}
  .nowrap {{ white-space: nowrap; }}
  .center {{ text-align: center; }}
  .muted {{ color: var(--muted); }}

  /* Header / Hero (UpGuard-inspired dark executive band + YSP gold stripe) */
  .hero {{
    background: linear-gradient(135deg, var(--navy) 0%, #0F1D3D 55%, var(--navy-2) 100%);
    color: #fff;
    border-bottom: 4px solid var(--accent);
    padding: 26px 28px 24px;
  }}
  .hero-inner {{ max-width: 1340px; margin: 0 auto; }}
  .hero-top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; flex-wrap: wrap; }}
  .brand {{ display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }}
  .brand-mark {{
    background: var(--accent); color: var(--navy); font-weight: 900; font-size: 14px;
    padding: 4px 10px; border-radius: 6px; letter-spacing: 0.06em;
  }}
  .brand-sub {{ color: #CBD5E1; font-size: 12px; letter-spacing: 0.04em; text-transform: uppercase; font-weight: 600; }}
  .hero h1 {{ margin: 4px 0 6px; font-size: 24px; font-weight: 800; letter-spacing: -0.02em; }}
  .hero-meta {{ display: flex; flex-wrap: wrap; gap: 10px 22px; color: #CBD5E1; font-size: 12.5px; margin-top: 8px; }}
  .hero-meta strong {{ color: #FFFFFF; font-weight: 600; }}
  .hero-actions {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  .btn {{
    appearance: none; border: 1px solid rgba(255,255,255,0.22); background: rgba(255,255,255,0.08);
    color: #fff; padding: 7px 12px; border-radius: 8px; font-size: 12px; font-weight: 600;
    cursor: pointer; transition: background .15s;
  }}
  .btn:hover {{ background: rgba(255,255,255,0.18); }}
  .btn-primary {{ background: var(--accent); color: var(--navy); border-color: var(--accent); }}
  .btn-primary:hover {{ background: #FBBF24; }}

  .hero-score-band {{
    display: grid; grid-template-columns: 150px 1fr; gap: 24px; align-items: center;
    margin-top: 20px; padding-top: 18px; border-top: 1px solid rgba(255,255,255,0.12);
  }}
  .verdict-card {{
    background: {ds['bg']}; color: {ds['text']}; border: 2px solid {ds['border']};
    border-radius: 12px; padding: 16px 20px; display: flex; align-items: center; gap: 16px;
  }}
  .verdict-icon {{
    width: 46px; height: 46px; min-width: 46px; border-radius: 50%;
    background: {ds['badge']}; color: #fff; display: flex; align-items: center; justify-content: center;
    font-size: 24px; font-weight: 900;
  }}
  .verdict-eyebrow {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .08em; opacity: .85; }}
  .verdict-title {{ font-size: 22px; font-weight: 900; letter-spacing: -0.01em; line-height: 1.15; margin: 2px 0; }}
  .verdict-reason {{ font-size: 13px; margin: 2px 0 0; }}

  /* Layout container */
  .container {{ max-width: 1340px; margin: 20px auto 48px; padding: 0 24px; }}
  .card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    box-shadow: var(--shadow); padding: 20px 22px; margin-bottom: 18px;
  }}
  .section-head {{
    display: flex; justify-content: space-between; align-items: flex-start; gap: 12px;
    margin-bottom: 14px; flex-wrap: wrap;
  }}
  .section-head h2 {{ margin: 0; font-size: 16.5px; font-weight: 800; color: var(--navy); letter-spacing: -0.01em; }}
  .section-sub {{ margin: 2px 0 0; color: var(--muted); font-size: 12.5px; }}

  /* KPI Strip */
  .kpi-grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin-bottom: 18px; }}
  .kpi {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px; box-shadow: var(--shadow);
  }}
  .kpi-label {{ font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: .05em; }}
  .kpi-val {{ font-size: 26px; font-weight: 800; margin: 4px 0 2px; letter-spacing: -0.02em; }}
  .kpi-sub {{ font-size: 11.5px; color: var(--muted); }}
  .c-red {{ color: var(--red); }}
  .c-amber {{ color: var(--amber); }}
  .c-green {{ color: var(--green); }}
  .c-blue {{ color: var(--blue); }}

  /* Ownership Split Banner (Editable vs 3rd-Party JARs) */
  .split-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 18px; }}
  .split-card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px 18px; box-shadow: var(--shadow); display: flex; justify-content: space-between; align-items: center; gap: 12px;
  }}
  .split-left {{ border-left: 4px solid var(--red); }}
  .split-right {{ border-left: 4px solid var(--blue); }}
  .split-title {{ font-size: 13.5px; font-weight: 800; color: var(--navy); }}
  .split-desc {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .split-nums {{ text-align: right; min-width: 120px; }}
  .split-big {{ font-size: 28px; font-weight: 900; line-height: 1; }}
  .split-small {{ font-size: 11px; color: var(--muted); margin-top: 3px; }}

  /* Analytics row */
  .analytics-grid {{ display: grid; grid-template-columns: 1fr 1fr 1.15fr; gap: 14px; margin-bottom: 18px; }}
  .bar-row {{ display: grid; grid-template-columns: 74px 1fr 34px; gap: 10px; align-items: center; margin: 8px 0; }}
  .bar-label {{ font-size: 11px; font-weight: 700; color: #334155; }}
  .bar-track {{ background: #E2E8F0; height: 10px; border-radius: 99px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 99px; min-width: 2px; }}
  .bar-count {{ font-size: 12px; font-weight: 700; text-align: right; color: var(--navy); }}

  .donut-wrap {{ display: flex; align-items: center; gap: 18px; }}
  .donut-legend {{ font-size: 12.5px; line-height: 1.9; color: #334155; }}
  .dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 7px; }}

  .ext-chip {{ display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 11.5px; font-weight: 700; margin: 2px 3px 2px 0; font-family: ui-monospace, monospace; }}
  .ext-core {{ background: #DCFCE7; color: #166534; border: 1px solid #86EFAC; }}
  .ext-asset {{ background: #DBEAFE; color: #1E40AF; border: 1px solid #93C5FD; }}
  .ext-asset-review {{ background: #FEF3C7; color: #92400E; border: 1px solid #FCD34D; }}
  .ext-obs {{ display: inline-block; background: #F1F5F9; color: #334155; padding: 2px 7px; border-radius: 5px; font-size: 11px; margin: 2px 3px 2px 0; font-family: ui-monospace, monospace; }}

  /* Pills & Severity Badges */
  .pill {{
    display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px;
    font-size: 10.5px; font-weight: 800; letter-spacing: .04em; text-transform: uppercase;
  }}
  .pill-pass {{ background: #DCFCE7; color: #166534; }}
  .pill-fail {{ background: #FEE2E2; color: #991B1B; }}
  .pill-review {{ background: #FEF3C7; color: #92400E; }}
  .pill-supp {{ background: #E0E7FF; color: #3730A3; }}
  .pill-na {{ background: #F1F5F9; color: #64748B; }}

  .sev {{
    display: inline-block; padding: 2px 8px; border-radius: 5px; font-size: 10.5px;
    font-weight: 800; letter-spacing: .04em; min-width: 68px; text-align: center;
  }}
  .sev-critical {{ background: #991B1B; color: #FFFFFF; }}
  .sev-high {{ background: #EA580C; color: #FFFFFF; }}
  .sev-medium {{ background: #FEF3C7; color: #92400E; border: 1px solid #FCD34D; }}
  .sev-low {{ background: #DBEAFE; color: #1E40AF; border: 1px solid #93C5FD; }}
  .sev-info {{ background: #F1F5F9; color: #475569; }}

  .mb {{ display: inline-block; font-size: 10.5px; font-weight: 700; padding: 1px 6px; border-radius: 4px; margin-right: 3px; }}
  .mb-c {{ background: #FEE2E2; color: #991B1B; }}
  .mb-h {{ background: #FFEDD5; color: #9A3412; }}
  .mb-m {{ background: #FEF3C7; color: #92400E; }}
  .mb-l {{ background: #DBEAFE; color: #1E40AF; }}

  .scope-pill {{ display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; }}
  .scope-pub {{ background: #FEE2E2; color: #7F1D1D; }}
  .scope-ed {{ background: #F1F5F9; color: #334155; }}
  .scope-tp {{ background: #DBEAFE; color: #1E3A8A; }}

  /* Tables */
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th {{
    text-align: left; padding: 10px 10px; font-size: 11px; font-weight: 700;
    color: var(--muted); text-transform: uppercase; letter-spacing: .04em;
    border-bottom: 2px solid var(--border); background: #F8FAFC;
  }}
  td {{ padding: 10px 10px; border-bottom: 1px solid #EEF2F6; vertical-align: top; }}
  .cat-name {{ font-weight: 700; color: var(--navy); }}
  .cat-desc {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; max-width: 460px; }}
  .mini-score-wrap {{ display: flex; align-items: center; gap: 8px; min-width: 110px; }}
  .mini-track {{ flex: 1; height: 7px; background: #E2E8F0; border-radius: 99px; overflow: hidden; }}
  .mini-fill {{ height: 100%; border-radius: 99px; }}
  .mini-num {{ font-weight: 800; font-size: 12px; min-width: 26px; text-align: right; }}

  /* Findings interactive controls */
  .filter-bar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }}
  .tab-btn {{
    appearance: none; border: 1px solid var(--border); background: #F8FAFC; color: #334155;
    padding: 5px 11px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer;
  }}
  .tab-btn.active {{ background: var(--navy); color: #fff; border-color: var(--navy); }}
  .filter-input, .filter-select {{
    border: 1px solid #CBD5E1; border-radius: 8px; padding: 6px 10px; font-size: 12px; background: #fff; color: var(--text);
  }}
  .filter-input {{ min-width: 220px; flex: 1; max-width: 340px; }}

  .finding-row {{ cursor: pointer; transition: background .12s; }}
  .finding-row:hover {{ background: #F8FAFC; }}
  .id-cell {{ font-weight: 700; color: var(--navy); }}
  .chev {{ display: inline-block; width: 12px; color: var(--muted); font-size: 11px; margin-right: 4px; transition: transform .15s; }}
  .chev.open {{ transform: rotate(90deg); }}
  .f-title {{ font-weight: 700; color: var(--navy); }}
  .f-path {{ color: var(--muted); font-size: 11.5px; word-break: break-all; margin-top: 2px; }}
  .detail-panel {{ background: #F8FAFC; border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }}
  .detail-grid {{ display: grid; grid-template-columns: 1.2fr 1fr; gap: 18px; }}
  .d-label {{ font-size: 11px; font-weight: 800; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; margin: 0 0 4px; }}
  .d-label-inline {{ font-weight: 700; color: var(--muted); font-size: 12px; }}
  .d-text {{ margin: 0 0 10px; font-size: 12.5px; color: #1E293B; }}
  .d-code {{
    margin: 0 0 8px; background: #0F172A; color: #E2E8F0; padding: 9px 12px;
    border-radius: 6px; font-size: 11.5px; overflow-x: auto; white-space: pre-wrap; word-break: break-word;
  }}
  .d-meta-row {{ font-size: 12px; display: grid; gap: 4px; margin-bottom: 10px; }}
  .comp-wrap {{ display: flex; flex-wrap: wrap; gap: 4px; margin-top: 6px; }}
  .comp-tag {{ background: #E2E8F0; color: #1E293B; padding: 2px 7px; border-radius: 4px; font-size: 10.5px; font-weight: 600; }}
  .detail-supp {{ background: #EEF2FF; border: 1px solid #C7D2FE; color: #312E81; padding: 8px 10px; border-radius: 6px; font-size: 12px; margin-top: 6px; }}

  /* Scanned vs Not Scanned */
  .scan-grid {{ display: grid; grid-template-columns: 1fr 1.1fr; gap: 14px; margin-bottom: 14px; }}
  .scan-box {{ border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; background: #F8FAFC; }}
  .scan-box h3 {{ margin: 0 0 8px; font-size: 13.5px; color: var(--navy); }}
  .scan-list {{ margin: 0; padding-left: 18px; font-size: 12.5px; color: #334155; }}
  .scan-list li {{ margin: 4px 0; }}
  .ns-chip {{ display: inline-block; background: #E2E8F0; color: #334155; padding: 2px 8px; border-radius: 99px; font-size: 11px; margin: 2px 4px 2px 0; }}
  .ns-cat {{ background: #F1F5F9; border: 1px solid #CBD5E1; color: #334155; padding: 2px 7px; border-radius: 5px; font-size: 11px; font-weight: 600; }}
  .f-path-ns {{ max-width: 420px; word-break: break-all; }}

  /* Collapsible dropdown (Hashes section below & optional sub-details) */
  details.dropdown-card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    box-shadow: var(--shadow); margin-bottom: 18px; overflow: hidden;
  }}
  details.dropdown-card > summary {{
    list-style: none; cursor: pointer; padding: 16px 22px; display: flex;
    justify-content: space-between; align-items: center; gap: 12px;
    background: #FFFFFF; user-select: none;
  }}
  details.dropdown-card > summary::-webkit-details-marker {{ display: none; }}
  details.dropdown-card > summary:hover {{ background: #F8FAFC; }}
  .dd-title {{ font-size: 16px; font-weight: 800; color: var(--navy); display: flex; align-items: center; gap: 10px; }}
  .dd-arrow {{
    display: inline-flex; width: 24px; height: 24px; border-radius: 6px; background: #F1F5F9;
    align-items: center; justify-content: center; font-size: 12px; transition: transform .18s;
  }}
  details[open] > summary .dd-arrow {{ transform: rotate(90deg); background: var(--navy); color: #fff; }}
  .dd-body {{ padding: 0 22px 20px; border-top: 1px solid var(--border); }}
  .h-path {{ max-width: 390px; word-break: break-all; }}
  .h-sha {{ display: flex; align-items: center; gap: 8px; word-break: break-all; color: #334155; }}
  .copy-btn {{
    appearance: none; border: 1px solid #CBD5E1; background: #fff; color: #334155;
    border-radius: 5px; padding: 2px 7px; font-size: 10.5px; font-weight: 700; cursor: pointer; white-space: nowrap;
  }}
  .copy-btn:hover {{ background: #F1F5F9; }}

  /* Sub-details (Diffs) */
  details.sub-details {{ border: 1px solid var(--border); border-radius: 8px; margin-bottom: 10px; overflow: hidden; }}
  summary.sub-summary {{ cursor: pointer; padding: 9px 14px; background: #F8FAFC; display: flex; justify-content: space-between; font-weight: 700; }}
  .diff-body {{ font-family: ui-monospace, monospace; font-size: 11.5px; padding: 10px; background: #0F172A; color: #CBD5E1; overflow-x: auto; }}
  .diff-add {{ color: #86EFAC; background: rgba(22,163,74,.14); }}
  .diff-del {{ color: #FCA5A5; background: rgba(220,38,38,.14); }}
  .diff-hdr {{ color: #93C5FD; font-weight: 700; }}
  .diff-s-add {{ color: #059669; font-weight: 700; }}
  .diff-s-del {{ color: #DC2626; font-weight: 700; }}

  /* Sign-off grid */
  .signoff-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-top: 16px; }}
  .signoff-box {{ border: 1px dashed #CBD5E1; border-radius: 8px; padding: 12px; background: #F8FAFC; }}
  .signoff-role {{ font-size: 11px; font-weight: 800; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .signoff-line {{ border-bottom: 1px solid #94A3B8; height: 28px; margin: 4px 0 6px; }}
  .signoff-sub {{ font-size: 11px; color: var(--muted); }}

  .warn-banner {{
    background: #FFFBEB; border: 1px solid #FCD34D; color: #92400E;
    padding: 12px 16px; border-radius: 10px; margin-bottom: 16px; font-size: 12.5px;
  }}
  .warn-banner ul {{ margin: 4px 0 0; padding-left: 18px; }}
  .info-note {{ background: #F1F5F9; padding: 8px 12px; border-radius: 6px; margin-top: 10px; font-size: 12px; color: #475569; }}
  .empty-state {{ text-align: center; padding: 28px 16px; color: var(--muted); font-size: 13px; }}
  .footer {{ text-align: center; color: var(--muted); font-size: 11.5px; margin-top: 24px; padding-top: 14px; border-top: 1px solid var(--border); }}

  @media (max-width: 1024px) {{
    .kpi-grid {{ grid-template-columns: repeat(3, 1fr); }}
    .analytics-grid, .split-grid, .scan-grid, .detail-grid, .signoff-grid {{ grid-template-columns: 1fr; }}
    .hero-score-band {{ grid-template-columns: 1fr; }}
  }}
  @media print {{
    body {{ background: #fff; }}
    .hero-actions, .filter-bar, .copy-btn {{ display: none !important; }}
    .card, details.dropdown-card {{ box-shadow: none; break-inside: avoid; }}
    .hero {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    .pill, .sev, .verdict-card, .verdict-icon, .bar-fill, .mini-fill {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  }}
</style>
</head>
<body>

<header class="hero">
  <div class="hero-inner">
    <div class="hero-top">
      <div>
        <div class="brand">
          <span class="brand-mark">YSP</span>
          <span class="brand-sub">DeployGuard &middot; Production Deployment Security Report</span>
        </div>
        <h1>{_esc(report.app_name)} &mdash; Release {_esc(report.deployment_ref)}</h1>
        <div class="hero-meta">
          <div>Environment: <strong>{_esc(report.environment)}</strong></div>
          <div>Policy: <strong>{_esc(report.policy_name)}</strong></div>
          <div>Scan Mode: <strong>{_esc(report.mode.upper())}</strong></div>
          <div>Generated: <strong>{_esc(report.generated_at)}</strong></div>
          <div>Duration: <strong>{report.scan_duration_ms} ms</strong></div>
          {f'<div>Reviewer: <strong>{_esc(report.reviewer)}</strong></div>' if report.reviewer else ''}
        </div>
        <div class="hero-meta" style="margin-top:4px;">
          <div>Target: <strong class="mono">{_esc(report.target_path)}</strong></div>
          <div>Manifest: <strong>{_esc(s.manifest_status)}</strong></div>
        </div>
      </div>
      <div class="hero-actions">
        <button type="button" class="btn" onclick="downloadFindingsCsv()">Findings CSV</button>
        <button type="button" class="btn" onclick="downloadHashesCsv()">Hashes CSV</button>
        <button type="button" class="btn" onclick="downloadJson()">Export JSON</button>
        <button type="button" class="btn btn-primary" onclick="window.print()">Print / Save PDF</button>
      </div>
    </div>

    <div class="hero-score-band">
      <div style="text-align:center;">
        {_svg_score_ring(s.score, s.grade)}
      </div>
      <div class="verdict-card">
        <div class="verdict-icon">{ds['icon']}</div>
        <div>
          <div class="verdict-eyebrow">Deployment Decision Gate</div>
          <div class="verdict-title">{_esc(s.decision)}</div>
          <p class="verdict-reason">{_esc(s.decision_reason)}</p>
        </div>
      </div>
    </div>
  </div>
</header>

<main class="container">
  {warnings_html}

  <!-- KPI Summary Strip -->
  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Active Findings</div>
      <div class="kpi-val {'c-red' if s.editable_fail_findings else ('c-amber' if s.active_findings else 'c-green')}">{s.active_findings}</div>
      <div class="kpi-sub">{s.suppressed_findings} approved exception(s)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Critical / High</div>
      <div class="kpi-val {'c-red' if (s.severity_counts.get('CRITICAL', 0) + s.severity_counts.get('HIGH', 0)) else 'c-green'}">{s.severity_counts.get('CRITICAL', 0)} / {s.severity_counts.get('HIGH', 0)}</div>
      <div class="kpi-sub">{s.severity_counts.get('MEDIUM', 0)} Medium &middot; {s.severity_counts.get('LOW', 0)} Low</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Public Allow-List</div>
      <div class="kpi-val {'c-red' if s.public_files_flagged else 'c-green'}">{s.public_files_allowed_core + s.public_files_allowed_asset} / {s.public_files_total}</div>
      <div class="kpi-sub">{s.public_files_flagged} flagged non-whitelisted</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Files Discovered</div>
      <div class="kpi-val c-blue">{s.total_files_discovered}</div>
      <div class="kpi-sub">{_fmt_bytes(s.total_bytes_discovered)} total root size</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">JARs Inspected</div>
      <div class="kpi-val c-blue">{s.jars_total}</div>
      <div class="kpi-sub">{s.jars_first_party} 1st-party &middot; {s.jars_third_party} 3rd-party</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Not Content-Scanned</div>
      <div class="kpi-val {'c-amber' if s.files_not_scanned else 'c-green'}">{s.files_not_scanned}</div>
      <div class="kpi-sub">Bytecode, binaries, protected</div>
    </div>
  </section>

  <!-- Editable vs Third-Party JAR Ownership Split -->
  <section class="split-grid">
    <div class="split-card split-left">
      <div>
        <div class="split-title">Our Files &mdash; We Can Fix These</div>
        <div class="split-desc">Public web pages, settings files under WEB-INF/META-INF, loose patch files, and our own JAR files. Any FAIL here stops deployment.</div>
      </div>
      <div class="split-nums">
        <div class="split-big {'c-red' if s.editable_fail_findings else ('c-amber' if s.editable_review_findings else 'c-green')}">{s.editable_fail_findings + s.editable_review_findings}</div>
        <div class="split-small">{s.editable_fail_findings} Fail &middot; {s.editable_review_findings} Review</div>
      </div>
    </div>
    <div class="split-card split-right">
      <div>
        <div class="split-title">Third-Party JAR Files &mdash; Cannot Edit Directly</div>
        <div class="split-desc">Settings/property files hidden inside vendor or library JARs. Marked 'Needs Review' so the team can check if they are safe or ask the vendor.</div>
      </div>
      <div class="split-nums">
        <div class="split-big {'c-amber' if s.third_party_jar_findings else 'c-green'}">{s.third_party_jar_findings}</div>
        <div class="split-small">{s.jar_entries_inspected} JAR files checked</div>
      </div>
    </div>
  </section>

  <!-- Visual Analytics Row -->
  <section class="analytics-grid">
    <div class="card" style="margin-bottom:0;">
      <div class="section-head" style="margin-bottom:8px;">
        <div>
          <h2>Severity Distribution</h2>
          <p class="section-sub">Active (non-suppressed) findings by severity</p>
        </div>
      </div>
      {_svg_severity_bars(s.severity_counts)}
    </div>

    <div class="card" style="margin-bottom:0;">
      <div class="section-head" style="margin-bottom:8px;">
        <div>
          <h2>Scan Coverage Breakdown</h2>
          <p class="section-sub">Full content scanned vs. metadata/not-scanned</p>
        </div>
      </div>
      {_svg_coverage_donut(s.files_scanned_content, s.files_scanned_metadata_only, s.files_not_scanned)}
    </div>

    <div class="card" style="margin-bottom:0;">
      <div class="section-head" style="margin-bottom:8px;">
        <div>
          <h2>Public Folder Extension Whitelist</h2>
          <p class="section-sub">Strict allow-list only &mdash; NO blacklisting</p>
        </div>
      </div>
      <div style="margin-bottom:6px;">
        <div class="d-label" style="margin-bottom:3px;">Core CISO Baseline (Allowed)</div>
        {core_chips}
      </div>
      <div style="margin-bottom:6px;">
        <div class="d-label" style="margin-bottom:3px;">Approved Images Register ({'Needs Review in Strict Mode' if report.policy_profile == 'strict-ciso' else 'Allowed'})</div>
        {asset_chips}
      </div>
      <div style="margin-top:8px;">
        <div class="d-label" style="margin-bottom:3px;">Observed Root Extensions</div>
        {ext_obs_html or '<span class="muted">None</span>'}
      </div>
    </div>
  </section>

  <!-- Category Scorecard -->
  <section class="card">
    <div class="section-head">
      <div>
        <h2>Security Check Scorecard</h2>
        <p class="section-sub">Each security area is marked <strong>PASS</strong>, <strong>FAIL</strong>, or <strong>NEEDS REVIEW</strong> with a simple score out of 100.</p>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Category</th>
            <th>Status</th>
            <th>Score</th>
            <th>Findings (C/H/M/L)</th>
            <th>YSP Reference</th>
            <th class="center">Suppressed</th>
          </tr>
        </thead>
        <tbody>
          {''.join(cat_rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <!-- Detailed Findings Explorer -->
  <section class="card">
    <div class="section-head">
      <div>
        <h2>All Issues Found</h2>
        <p class="section-sub">Click any row to see what it means and how to fix it. Real passwords and secret keys are <strong>never</strong> shown in this report.</p>
      </div>
    </div>
    <div class="filter-bar">
      <button type="button" class="tab-btn active" data-tab="ACTIVE" onclick="setTab('ACTIVE', this)">All Active ({s.active_findings})</button>
      <button type="button" class="tab-btn" data-tab="EDITABLE" onclick="setTab('EDITABLE', this)">Our Files ({s.editable_fail_findings + s.editable_review_findings})</button>
      <button type="button" class="tab-btn" data-tab="THIRD_PARTY" onclick="setTab('THIRD_PARTY', this)">Third-Party JARs ({s.third_party_jar_findings})</button>
      <button type="button" class="tab-btn" data-tab="FAIL" onclick="setTab('FAIL', this)">Blocking FAIL ({sum(1 for f in report.findings if f.status == 'FAIL')})</button>
      <button type="button" class="tab-btn" data-tab="REVIEW" onclick="setTab('REVIEW', this)">Needs Review ({sum(1 for f in report.findings if f.status == 'NEEDS_REVIEW')})</button>
      <button type="button" class="tab-btn" data-tab="SUPPRESSED" onclick="setTab('SUPPRESSED', this)">Approved Exceptions ({s.suppressed_findings})</button>
    </div>
    <div class="filter-bar">
      <input type="text" class="filter-input" id="fSearch" placeholder="Search path, rule ID, parameter, or title..." oninput="applyFindingFilters()">
      <select class="filter-select" id="fCat" onchange="applyFindingFilters()">
        {''.join(cat_options_html)}
      </select>
      <select class="filter-select" id="fSev" onchange="applyFindingFilters()">
        <option value="ALL">All Severities</option>
        <option value="CRITICAL">Critical</option>
        <option value="HIGH">High</option>
        <option value="MEDIUM">Medium</option>
        <option value="LOW">Low</option>
        <option value="INFO">Info</option>
      </select>
      <span class="muted" id="fCountLabel"></span>
    </div>

    <div class="table-wrap">
      <table id="findingsTable">
        <thead>
          <tr>
            <th>ID</th>
            <th>Severity</th>
            <th>Status</th>
            <th>Finding &amp; File Path</th>
            <th>Ownership / Scope</th>
            <th>Rule ID</th>
          </tr>
        </thead>
        <tbody>
          {''.join(finding_rows_html) if finding_rows_html else '<tr><td colspan="6" class="empty-state">No findings detected. All scanned controls passed!</td></tr>'}
        </tbody>
      </table>
      <div id="noFilterMatch" class="empty-state" style="display:none;">No findings match the current filter selection.</div>
    </div>
  </section>

  {diff_section_html}

  <!-- Scanned vs Not Scanned Transparency Section -->
  <section class="card">
    <div class="section-head">
      <div>
        <h2>What Was Scanned vs. What Was Not Scanned</h2>
        <p class="section-sub">A clear, honest list showing exactly what this tool checked automatically and what still needs a quick human check.</p>
      </div>
    </div>
    <div class="scan-grid">
      <div class="scan-box">
        <h3>&#10003; What WAS Scanned</h3>
        <ul class="scan-list">
          <li><strong>{len(scanned_content_records)}</strong> root text/config/web/script/certificate files fully content-scanned.</li>
          <li><strong>{s.public_files_total}</strong> public folder files checked against the strict extension whitelist ({len(scanned_pub_allowed)} allowed, {len(scanned_pub_flagged)} flagged).</li>
          <li><strong>{s.protected_files_total}</strong> protected files under <code>WEB-INF/</code> and <code>META-INF/</code> checked for backups, keys, credentials, and red flags.</li>
          <li><strong>{s.archives_inspected}</strong> archive(s) and <strong>{s.jars_total}</strong> JAR(s) ({s.jars_first_party} first-party, {s.jars_third_party} third-party) inspected safely in-memory (no disk extraction).</li>
          <li><strong>{s.jar_entries_inspected}</strong> JAR entries screened; <strong>{len(scanned_nested_records)}</strong> nested config/text entries scanned inside archives/JARs.</li>
          <li><strong>All {s.total_files_discovered}</strong> discovered files hashed (SHA-256) and recorded in the collapsible Hashes dropdown below.</li>
          <li><strong>32-hex analysis:</strong> Printable ASCII decode test + cross-file reuse correlation using non-reversible fingerprints.</li>
        </ul>
      </div>
      <div class="scan-box">
        <h3>&#9888; What Was NOT Scanned (and Why)</h3>
        <div style="margin-bottom:8px;">{ns_summary_pills}</div>
        <ul class="scan-list">
          <li><strong>Bytecode (<code>.class</code>):</strong> Hashed &amp; path-checked; compiled bytecode is not decompiled.</li>
          <li><strong>Binary Assets / Documents:</strong> Images, fonts, PDFs, Office docs, compiled <code>.jasper</code> hashed &amp; extension-checked; binary payloads not text-parsed.</li>
          <li><strong>Encrypted Keystores / Archives:</strong> Password-protected <code>.p12</code>/<code>.jceks</code>/<code>.zip</code> require manual <code>keytool</code> / IT-KMU custody check.</li>
          <li><strong>Safety Guards:</strong> Symlinks never followed; Zip Slip entries never extracted; size/ratio/depth caps prevent Zip Bombs.</li>
          <li><strong>Post-Deploy Controls:</strong> Live HTTP 404 probes, Oracle Linux file permissions, runtime-generated files, and IT/KMU provenance require operational verification.</li>
        </ul>
      </div>
    </div>

    <details class="sub-details">
      <summary class="sub-summary">
        <span>View Complete "Not Scanned" Item Ledger ({len(report.not_scanned)} items)</span>
        <span class="muted">Click to expand</span>
      </summary>
      <div class="table-wrap" style="padding:0 10px 10px;">
        <table>
          <thead>
            <tr>
              <th>Item / Control</th>
              <th>Reason Category</th>
              <th>Type</th>
              <th>Size</th>
              <th>Explanation</th>
            </tr>
          </thead>
          <tbody>
            {''.join(ns_rows_html)}
          </tbody>
        </table>
        {ns_truncated_note}
      </div>
    </details>
  </section>

  <!-- 25-Item Mandatory YSP Production Deployment Security Checklist -->
  <section class="card">
    <div class="section-head">
      <div>
        <h2>Mandatory Production Deployment Security Checklist (YSP Table 14-1)</h2>
        <p class="section-sub">Auto-populated from scan evidence. Items marked "Manual Verification" require Release/AMS/IT-KMU confirmation before release approval.</p>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th class="center">#</th>
            <th>Validation Item</th>
            <th>Expected Result</th>
            <th>Status</th>
            <th>Evidence Reference</th>
          </tr>
        </thead>
        <tbody>
          {''.join(chk_rows_html)}
        </tbody>
      </table>
    </div>
    <div class="signoff-grid">
      <div class="signoff-box">
        <div class="signoff-role">Deployment Engineer</div>
        <div class="signoff-line"></div>
        <div class="signoff-sub">Name / Signature / Date</div>
      </div>
      <div class="signoff-box">
        <div class="signoff-role">Deployment Team Lead</div>
        <div class="signoff-line"></div>
        <div class="signoff-sub">Name / Signature / Date</div>
      </div>
      <div class="signoff-box">
        <div class="signoff-role">IT / KMU Attestation</div>
        <div class="signoff-line"></div>
        <div class="signoff-sub">Secrets Source Verified / Date</div>
      </div>
      <div class="signoff-box">
        <div class="signoff-role">CISO Exception Ref (if any)</div>
        <div class="signoff-line"></div>
        <div class="signoff-sub">Nelby Joseph / Ticket Ref</div>
      </div>
    </div>
  </section>

  <!-- SEPARATE COLLAPSIBLE DROPDOWN FOR SHA-256 HASHES (Placed below main report) -->
  <details class="dropdown-card" id="hashesDropdown">
    <summary>
      <div class="dd-title">
        <span class="dd-arrow">&#9656;</span>
        <span>File Integrity &amp; SHA-256 Hashes Inventory</span>
        <span class="pill pill-na">{len(report.file_records)} files</span>
        {f'<span class="pill pill-pass">Manifest {s.manifest_status}</span>' if s.manifest_status == 'VERIFIED' else (f'<span class="pill pill-fail">Manifest {s.manifest_status}</span>' if s.manifest_status == 'FAILED' else '')}
      </div>
      <span class="muted" style="font-size:12px;">Separate dropdown &mdash; click to expand hashes</span>
    </summary>
    <div class="dd-body">
      <div style="padding-top:14px;">
        {f'<div class="info-note" style="margin-top:0;margin-bottom:12px;"><strong>Root Package SHA-256:</strong> <span class="mono">{_esc(report.package_sha256)}</span></div>' if report.target_type == 'archive' else ''}
        <div class="filter-bar">
          <input type="text" class="filter-input" id="hSearch" placeholder="Filter by file path or SHA-256 hash..." oninput="applyHashFilters()">
          <select class="filter-select" id="hScope" onchange="applyHashFilters()">
            <option value="ALL">All Scopes</option>
            <option value="public">Public Folder</option>
            <option value="protected">Protected (WEB-INF/META-INF)</option>
            <option value="config">Config Patch</option>
            <option value="jar_first_party">First-Party JAR Entries</option>
            <option value="jar_third_party">Third-Party JAR Entries</option>
            <option value="archive">Root Archive</option>
          </select>
          <button type="button" class="copy-btn" style="padding:6px 12px;" onclick="downloadHashesCsv()">Download Hashes CSV</button>
          <span class="muted" id="hCountLabel"></span>
        </div>
        <div class="table-wrap" style="max-height:520px;overflow-y:auto;border:1px solid var(--border);border-radius:8px;">
          <table id="hashesTable">
            <thead style="position:sticky;top:0;z-index:2;">
              <tr>
                <th>File Path</th>
                <th>Scope</th>
                <th>Size</th>
                <th>SHA-256 Hash</th>
                <th>Manifest</th>
              </tr>
            </thead>
            <tbody>
              {''.join(hash_rows_html)}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </details>

  <footer class="footer">
    Generated by <strong>{_esc(report.tool_name)} v{_esc(report.tool_version)}</strong> &middot;
    Aligned to <strong>{_esc(report.guideline_version)}</strong> &middot;
    100% Offline Self-Contained Report (Zero External Calls, Secrets Strictly Redacted)
  </footer>
</main>

<script id="reportData" type="application/json">{embedded_json}</script>
<script>
  const REPORT = JSON.parse(document.getElementById('reportData').textContent);
  let activeTab = 'ACTIVE';

  function toggleFindingDetail(id) {{
    const row = document.getElementById('detail-' + id);
    const chev = document.getElementById('chev-' + id);
    if (!row) return;
    const isHidden = row.style.display === 'none';
    row.style.display = isHidden ? 'table-row' : 'none';
    if (chev) chev.classList.toggle('open', isHidden);
  }}

  function setTab(tab, btn) {{
    activeTab = tab;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyFindingFilters();
  }}

  function applyFindingFilters() {{
    const q = (document.getElementById('fSearch').value || '').trim().toLowerCase();
    const cat = document.getElementById('fCat').value;
    const sev = document.getElementById('fSev').value;
    const rows = document.querySelectorAll('tr.finding-row');
    let visible = 0;

    rows.forEach(row => {{
      const id = row.querySelector('.id-cell')?.innerText.replace('▸','').trim();
      const detailRow = document.getElementById('detail-' + id);
      const st = row.dataset.status;
      const ed = row.dataset.editable === 'true';
      const rCat = row.dataset.category;
      const rSev = row.dataset.severity;
      const blob = row.dataset.search || '';

      let tabOk = true;
      if (activeTab === 'ACTIVE') tabOk = st !== 'SUPPRESSED';
      else if (activeTab === 'EDITABLE') tabOk = st !== 'SUPPRESSED' && ed;
      else if (activeTab === 'THIRD_PARTY') tabOk = st !== 'SUPPRESSED' && !ed;
      else if (activeTab === 'FAIL') tabOk = st === 'FAIL';
      else if (activeTab === 'REVIEW') tabOk = st === 'NEEDS_REVIEW';
      else if (activeTab === 'SUPPRESSED') tabOk = st === 'SUPPRESSED';

      const ok = tabOk && (cat === 'ALL' || rCat === cat) && (sev === 'ALL' || rSev === sev) && (!q || blob.includes(q));
      row.style.display = ok ? '' : 'none';
      if (!ok && detailRow) {{
        detailRow.style.display = 'none';
        const chev = document.getElementById('chev-' + id);
        if (chev) chev.classList.remove('open');
      }}
      if (ok) visible++;
    }});

    document.getElementById('fCountLabel').textContent = visible + ' shown';
    const empty = document.getElementById('noFilterMatch');
    if (empty) empty.style.display = (rows.length > 0 && visible === 0) ? 'block' : 'none';
  }}

  function applyHashFilters() {{
    const q = (document.getElementById('hSearch').value || '').trim().toLowerCase();
    const sc = document.getElementById('hScope').value;
    const rows = document.querySelectorAll('tr.hash-row');
    let visible = 0;
    rows.forEach(r => {{
      const ok = (sc === 'ALL' || r.dataset.scope === sc) && (!q || (r.dataset.search || '').includes(q));
      r.style.display = ok ? '' : 'none';
      if (ok) visible++;
    }});
    document.getElementById('hCountLabel').textContent = visible + ' of ' + rows.length + ' files';
  }}

  function copyText(text, btn) {{
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(() => {{
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => btn.textContent = prev, 1200);
      }});
    }}
  }}

  function csvEsc(v) {{
    const s = String(v == null ? '' : v);
    return '"' + s.replace(/"/g, '""') + '"';
  }}

  function triggerDownload(content, filename, mime) {{
    const blob = new Blob([content], {{ type: mime }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }}

  function safeSlug(s) {{
    return String(s || 'report').replace(/[^a-zA-Z0-9_-]+/g, '_');
  }}

  function downloadJson() {{
    triggerDownload(
      JSON.stringify(REPORT, null, 2),
      'ysp_deployguard_' + safeSlug(REPORT.deployment_ref) + '.json',
      'application/json'
    );
  }}

  function downloadFindingsCsv() {{
    const cols = ['id','status','severity','category','rule_id','location_type','editable','title','file_path','line_number','parameter_name','redacted_evidence','ysp_reference','remediation'];
    const all = (REPORT.findings || []).concat(REPORT.suppressed_findings || []);
    const lines = [cols.join(',')].concat(all.map(f => cols.map(c => csvEsc(f[c])).join(',')));
    triggerDownload(lines.join('\\r\\n'), 'ysp_findings_' + safeSlug(REPORT.deployment_ref) + '.csv', 'text/csv');
  }}

  function downloadHashesCsv() {{
    const cols = ['path','location_type','extension','extension_tier','size_bytes','sha256','manifest_status','scanned_content','scan_note'];
    const lines = [cols.join(',')].concat((REPORT.file_records || []).map(r => cols.map(c => csvEsc(r[c])).join(',')));
    triggerDownload(lines.join('\\r\\n'), 'ysp_hashes_' + safeSlug(REPORT.deployment_ref) + '.csv', 'text/csv');
  }}

  applyFindingFilters();
  applyHashFilters();
</script>
</body>
</html>
"""


def write_html_report(report: ScanReport, output_path: str) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html_report(report), encoding="utf-8")
    return out
