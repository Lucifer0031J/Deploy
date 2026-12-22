"""Generate a cleanly styled native Microsoft Word (.docx) version of the YSP DeployGuard Simple Scan Guide.

Uses Python standard library ONLY (valid OOXML ZIP archive) — zero external dependencies.
"""

import re
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape


NAVY = "0B1220"
NAVY_MID = "172554"
AMBER = "F59E0B"
SLATE_BG = "F8FAFC"
BORDER = "CBD5E1"
BLUE_BG = "EFF6FF"
BLUE_BAR = "2563EB"
RED_BG = "FEF2F2"
RED_BAR = "DC2626"
TEXT = "0F172A"
MUTED = "475569"
GREEN_TEXT = "166534"
AMBER_TEXT = "92400E"
RED_TEXT = "991B1B"


def _xml_esc(text: str) -> str:
    return escape(text, {'"': "&quot;", "'": "&apos;"})


def _runs_from_inline(text: str, base_color: str = TEXT, base_size_half_pt: int = 20, force_bold: bool = False) -> str:
    """Parse **bold**, *italic*, and `code` markdown tokens into OOXML <w:r> runs."""
    pattern = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)")
    parts = pattern.split(text)
    out = []
    for part in parts:
        if not part:
            continue
        bold = force_bold
        italic = False
        font = "Segoe UI"
        color = base_color
        sz = base_size_half_pt
        shade = ""
        val = part
        if part.startswith("**") and part.endswith("**"):
            bold = True
            val = part[2:-2]
        elif part.startswith("`") and part.endswith("`"):
            font = "Consolas"
            val = part[1:-1]
            sz = max(16, base_size_half_pt - 2)
            shade = '<w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/>'
            color = "1E293B"
        elif part.startswith("*") and part.endswith("*"):
            italic = True
            val = part[1:-1]

        # Color status words slightly for readability
        vl = val.strip().upper()
        if vl in ("PASS", "READY TO DEPLOY"):
            color = GREEN_TEXT
            bold = True
        elif vl in ("NEEDS REVIEW",):
            color = AMBER_TEXT
            bold = True
        elif vl in ("FAIL", "DO NOT DEPLOY"):
            color = RED_TEXT
            bold = True

        rpr = (
            f'<w:rPr>'
            f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>'
            f'{"<w:b/>" if bold else ""}'
            f'{"<w:i/>" if italic else ""}'
            f'<w:color w:val="{color}"/>'
            f'<w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/>'
            f'{shade}'
            f'</w:rPr>'
        )
        out.append(f'<w:r>{rpr}<w:t xml:space="preserve">{_xml_esc(val)}</w:t></w:r>')
    return "".join(out)


def _para(text: str, space_before: int = 0, space_after: int = 90, left_indent: int = 0, size: int = 20, color: str = TEXT, bold: bool = False) -> str:
    ind = f'<w:ind w:left="{left_indent}"/>' if left_indent else ""
    return (
        f'<w:p>'
        f'<w:pPr><w:spacing w:before="{space_before}" w:after="{space_after}" w:line="276" w:lineRule="auto"/>{ind}</w:pPr>'
        f'{_runs_from_inline(text, base_color=color, base_size_half_pt=size, force_bold=bold)}'
        f'</w:p>'
    )


def _bullet(text: str, level: int = 0) -> str:
    left = 360 + level * 280
    marker = "▪  " if level == 0 else "◦  "
    return (
        f'<w:p>'
        f'<w:pPr><w:spacing w:before="20" w:after="55" w:line="264" w:lineRule="auto"/>'
        f'<w:ind w:left="{left}" w:hanging="200"/></w:pPr>'
        f'<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:color w:val="{AMBER}"/><w:sz w:val="18"/></w:rPr>'
        f'<w:t xml:space="preserve">{marker}</w:t></w:r>'
        f'{_runs_from_inline(text, base_size_half_pt=19)}'
        f'</w:p>'
    )


def _heading(text: str, level: int = 1) -> str:
    if level == 2:
        return (
            f'<w:p>'
            f'<w:pPr>'
            f'<w:keepNext/>'
            f'<w:spacing w:before="240" w:after="90"/>'
            f'<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="4" w:color="{AMBER}"/></w:pBdr>'
            f'</w:pPr>'
            f'{_runs_from_inline(text, base_color=NAVY, base_size_half_pt=28, force_bold=True)}'
            f'</w:p>'
        )
    if level == 3:
        return (
            f'<w:p>'
            f'<w:pPr><w:keepNext/><w:spacing w:before="160" w:after="60"/></w:pPr>'
            f'{_runs_from_inline(text, base_color=NAVY_MID, base_size_half_pt=23, force_bold=True)}'
            f'</w:p>'
        )
    return (
        f'<w:p>'
        f'<w:pPr><w:keepNext/><w:spacing w:before="180" w:after="40"/></w:pPr>'
        f'{_runs_from_inline(text, base_color=NAVY, base_size_half_pt=21, force_bold=True)}'
        f'</w:p>'
    )


def _callout(text: str, bg: str = BLUE_BG, bar: str = BLUE_BAR, color: str = "1E3A8A") -> str:
    return (
        f'<w:tbl>'
        f'<w:tblPr><w:tblW w:w="9900" w:type="dxa"/>'
        f'<w:tblBorders>'
        f'<w:top w:val="none"/><w:right w:val="none"/><w:bottom w:val="none"/>'
        f'<w:left w:val="single" w:sz="24" w:space="0" w:color="{bar}"/>'
        f'</w:tblBorders>'
        f'<w:tblCellMar><w:top w:w="100" w:type="dxa"/><w:left w:w="160" w:type="dxa"/>'
        f'<w:bottom w:w="100" w:type="dxa"/><w:right w:w="140" w:type="dxa"/></w:tblCellMar>'
        f'</w:tblPr>'
        f'<w:tr><w:tc><w:tcPr><w:tcW w:w="9900" w:type="dxa"/>'
        f'<w:shd w:val="clear" w:color="auto" w:fill="{bg}"/></w:tcPr>'
        f'<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="260" w:lineRule="auto"/></w:pPr>'
        f'{_runs_from_inline(text, base_color=color, base_size_half_pt=19)}'
        f'</w:p></w:tc></w:tr></w:tbl>'
        f'<w:p><w:pPr><w:spacing w:before="0" w:after="60"/></w:pPr></w:p>'
    )


def _code_block(lines: list) -> str:
    inner = []
    for ln in lines:
        inner.append(
            f'<w:p><w:pPr><w:spacing w:before="0" w:after="20" w:line="240" w:lineRule="auto"/></w:pPr>'
            f'<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:color w:val="E2E8F0"/>'
            f'<w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr>'
            f'<w:t xml:space="preserve">{_xml_esc(ln)}</w:t></w:r></w:p>'
        )
    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="9900" w:type="dxa"/>'
        f'<w:tblBorders><w:top w:val="single" w:sz="4" w:color="{NAVY}"/>'
        f'<w:bottom w:val="single" w:sz="4" w:color="{NAVY}"/>'
        f'<w:left w:val="single" w:sz="4" w:color="{NAVY}"/>'
        f'<w:right w:val="single" w:sz="4" w:color="{NAVY}"/></w:tblBorders>'
        f'<w:tblCellMar><w:top w:w="90" w:type="dxa"/><w:left w:w="140" w:type="dxa"/>'
        f'<w:bottom w:w="90" w:type="dxa"/><w:right w:w="140" w:type="dxa"/></w:tblCellMar></w:tblPr>'
        f'<w:tr><w:tc><w:tcPr><w:tcW w:w="9900" w:type="dxa"/>'
        f'<w:shd w:val="clear" w:color="auto" w:fill="{NAVY}"/></w:tcPr>'
        f'{"".join(inner)}</w:tc></w:tr></w:tbl>'
        f'<w:p><w:pPr><w:spacing w:before="0" w:after="60"/></w:pPr></w:p>'
    )


def _table(rows: list) -> str:
    if not rows:
        return ""
    ncols = max(len(r) for r in rows)
    # Give sensible column widths totaling 9900 dxa (~6.87 in on A4)
    if ncols == 2:
        widths = [4400, 5500]
    elif ncols == 3:
        widths = [2500, 2200, 5200]
    elif ncols == 4:
        widths = [2300, 1400, 1700, 4500]
    else:
        w = 9900 // ncols
        widths = [w] * ncols

    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    trs = []
    for r_idx, row in enumerate(rows):
        is_hdr = r_idx == 0
        fill = NAVY if is_hdr else (SLATE_BG if r_idx % 2 == 0 else "FFFFFF")
        tcs = []
        for c_idx in range(ncols):
            val = row[c_idx].strip() if c_idx < len(row) else ""
            w = widths[c_idx]
            p_runs = _runs_from_inline(
                val,
                base_color="FFFFFF" if is_hdr else TEXT,
                base_size_half_pt=17 if is_hdr else 18,
                force_bold=is_hdr,
            )
            tcs.append(
                f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>'
                f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
                f'<w:vAlign w:val="top"/></w:tcPr>'
                f'<w:p><w:pPr><w:spacing w:before="20" w:after="20" w:line="240" w:lineRule="auto"/></w:pPr>'
                f'{p_runs}</w:p></w:tc>'
            )
        hdr_tag = "<w:tblHeader/>" if is_hdr else ""
        trs.append(f'<w:tr><w:trPr>{hdr_tag}<w:cantSplit/></w:trPr>{"".join(tcs)}</w:tr>')

    return (
        f'<w:tbl>'
        f'<w:tblPr><w:tblW w:w="9900" w:type="dxa"/>'
        f'<w:tblBorders>'
        f'<w:top w:val="single" w:sz="6" w:color="{BORDER}"/>'
        f'<w:left w:val="single" w:sz="4" w:color="{BORDER}"/>'
        f'<w:bottom w:val="single" w:sz="8" w:color="{NAVY}"/>'
        f'<w:right w:val="single" w:sz="4" w:color="{BORDER}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:color="E2E8F0"/>'
        f'<w:insideV w:val="single" w:sz="4" w:color="E2E8F0"/>'
        f'</w:tblBorders>'
        f'<w:tblCellMar><w:top w:w="75" w:type="dxa"/><w:left w:w="105" w:type="dxa"/>'
        f'<w:bottom w:w="75" w:type="dxa"/><w:right w:w="105" w:type="dxa"/></w:tblCellMar>'
        f'</w:tblPr>'
        f'<w:tblGrid>{grid}</w:tblGrid>'
        f'{"".join(trs)}'
        f'</w:tbl>'
        f'<w:p><w:pPr><w:spacing w:before="0" w:after="80"/></w:pPr></w:p>'
    )


def _banner(title: str, subtitle: str) -> str:
    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="9900" w:type="dxa"/>'
        f'<w:tblBorders>'
        f'<w:top w:val="none"/><w:left w:val="none"/><w:right w:val="none"/>'
        f'<w:bottom w:val="single" w:sz="36" w:space="0" w:color="{AMBER}"/>'
        f'</w:tblBorders>'
        f'<w:tblCellMar><w:top w:w="220" w:type="dxa"/><w:left w:w="260" w:type="dxa"/>'
        f'<w:bottom w:w="200" w:type="dxa"/><w:right w:w="260" w:type="dxa"/></w:tblCellMar></w:tblPr>'
        f'<w:tr><w:tc><w:tcPr><w:tcW w:w="9900" w:type="dxa"/>'
        f'<w:shd w:val="clear" w:color="auto" w:fill="{NAVY}"/></w:tcPr>'
        f'<w:p><w:pPr><w:spacing w:after="40"/></w:pPr>'
        f'<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:b/>'
        f'<w:color w:val="{AMBER}"/><w:sz w:val="20"/></w:rPr>'
        f'<w:t>YSP  |  DEPLOYGUARD DOCUMENTATION</w:t></w:r></w:p>'
        f'<w:p><w:pPr><w:spacing w:after="60"/></w:pPr>'
        f'<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:b/>'
        f'<w:color w:val="FFFFFF"/><w:sz w:val="40"/></w:rPr>'
        f'<w:t>{_xml_esc(title)}</w:t></w:r></w:p>'
        f'<w:p><w:pPr><w:spacing w:after="0"/></w:pPr>'
        f'<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/>'
        f'<w:color w:val="CBD5E1"/><w:sz w:val="20"/></w:rPr>'
        f'<w:t>{_xml_esc(subtitle)}</w:t></w:r></w:p>'
        f'</w:tc></w:tr></w:tbl>'
        f'<w:p><w:pPr><w:spacing w:before="0" w:after="100"/></w:pPr></w:p>'
    )


def convert_md_to_docx(md_path: Path, out_path: Path) -> None:
    lines = md_path.read_text(encoding="utf-8").splitlines()
    body_xml = [
        _banner(
            "YSP DeployGuard — Simple Scan Guide",
            "What We Check, How Our Logic Works, and What Every Result Means  |  Plain-English Edition",
        )
    ]

    i = 0
    skip_initial_titles = True
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()

        if skip_initial_titles and (s.startswith("# ") or s.startswith("### ")):
            i += 1
            continue
        if s == "---":
            skip_initial_titles = False
            i += 1
            continue
        if not s:
            i += 1
            continue
        skip_initial_titles = False

        # Fenced code block
        if s.startswith("```"):
            i += 1
            code_lines = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            body_xml.append(_code_block(code_lines))
            continue

        # Markdown table
        if s.startswith("|") and s.endswith("|"):
            tbl_rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                row_s = lines[i].strip().strip("|")
                cells = [c.strip() for c in row_s.split("|")]
                # Skip separator row like | --- | :---: |
                if all(re.match(r"^:?-{2,}:?$", c.replace(" ", "")) for c in cells):
                    i += 1
                    continue
                tbl_rows.append(cells)
                i += 1
            body_xml.append(_table(tbl_rows))
            continue

        # Headings
        if s.startswith("#### "):
            body_xml.append(_heading(s[5:], 4))
            i += 1
            continue
        if s.startswith("### "):
            body_xml.append(_heading(s[4:], 3))
            i += 1
            continue
        if s.startswith("## "):
            body_xml.append(_heading(s[3:], 2))
            i += 1
            continue

        # Callout blockquote
        if s.startswith("> "):
            q = s[2:]
            is_red = "DO NOT" in q.upper() or "NELBY" in q.upper()
            body_xml.append(_callout(q, bg=RED_BG if is_red else BLUE_BG, bar=RED_BAR if is_red else BLUE_BAR, color=RED_TEXT if is_red else "1E3A8A"))
            i += 1
            continue

        # Bullet lists (detect leading spaces for nesting)
        indent = len(raw) - len(raw.lstrip(" "))
        m_ul = re.match(r"^[-*]\s+(.*)$", s)
        m_ol = re.match(r"^(\d+\.)\s+(.*)$", s)
        if m_ul:
            body_xml.append(_bullet(m_ul.group(1), level=1 if indent >= 2 else 0))
            i += 1
            continue
        if m_ol:
            num, txt = m_ol.group(1), m_ol.group(2)
            body_xml.append(_para(f"**{num}** {txt}", space_before=20, space_after=55, left_indent=320 if indent >= 2 else 220, size=19))
            i += 1
            continue

        # Normal paragraph
        body_xml.append(_para(s))
        i += 1

    # Section properties: A4 portrait with clean margins + header & footer refs
    sect_pr = (
        '<w:sectPr>'
        '<w:headerReference w:type="default" r:id="rId1"/>'
        '<w:footerReference w:type="default" r:id="rId2"/>'
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1000" w:right="1000" w:bottom="950" w:left="1000" w:header="450" w:footer="450" w:gutter="0"/>'
        '</w:sectPr>'
    )

    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<w:body>{"".join(body_xml)}{sect_pr}</w:body></w:document>'
    )

    header_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="4" w:space="3" w:color="CBD5E1"/></w:pBdr>'
        '<w:jc w:val="right"/></w:pPr>'
        '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:color w:val="64748B"/><w:sz w:val="16"/></w:rPr>'
        '<w:t>YSP DeployGuard v1.0  |  Simple Scan Guide (Aligned to YSP Guidelines v1.0)</w:t></w:r></w:p></w:hdr>'
    )

    footer_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:p><w:pPr><w:pBdr><w:top w:val="single" w:sz="4" w:space="3" w:color="CBD5E1"/></w:pBdr>'
        '<w:tabs><w:tab w:val="right" w:pos="9900"/></w:tabs></w:pPr>'
        '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:color w:val="64748B"/><w:sz w:val="16"/></w:rPr>'
        '<w:t>Internal — Yalamanchili Solutions for Payments (Release &amp; AMS Teams)</w:t></w:r>'
        '<w:r><w:tab/></w:r>'
        '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:color w:val="64748B"/><w:sz w:val="16"/></w:rPr>'
        '<w:t xml:space="preserve">Page </w:t></w:r>'
        '<w:fldSimple w:instr="PAGE"/>'
        '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:color w:val="64748B"/><w:sz w:val="16"/></w:rPr>'
        '<w:t xml:space="preserve"> of </w:t></w:r>'
        '<w:fldSimple w:instr="NUMPAGES"/>'
        '</w:p></w:ftr>'
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'
        '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        '</Types>'
    )

    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '</Relationships>'
    )

    doc_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        '</Relationships>'
    )

    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:docDefaults><w:rPrDefault><w:rPr>'
        '<w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI" w:cs="Segoe UI"/>'
        '<w:sz w:val="20"/><w:szCs w:val="20"/><w:color w:val="0F172A"/>'
        '</w:rPr></w:rPrDefault></w:docDefaults>'
        '</w:styles>'
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("word/_rels/document.xml.rels", doc_rels)
        zf.writestr("word/document.xml", document_xml)
        zf.writestr("word/header1.xml", header_xml)
        zf.writestr("word/footer1.xml", footer_xml)
        zf.writestr("word/styles.xml", styles_xml)


if __name__ == "__main__":
    base = Path(__file__).resolve().parent
    src = base / "docs" / "YSP_DeployGuard_Easy_Guide.md"
    dst = base / "docs" / "YSP_DeployGuard_Easy_Guide.docx"
    convert_md_to_docx(src, dst)
    print(f"DOCX generated: {dst} ({dst.stat().st_size} bytes)")
