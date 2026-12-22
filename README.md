# YSP DeployGuard

Offline, zero-dependency **Production Deployment Package Security Scanner** built for the **Release Team** and **AMS Team**, aligned to the **YSP Production Deployment Security Guidelines v1.0 (10 Dec 2026)**.

Runs identically on **Windows** and **Oracle Linux** using Python 3.8+ standard library only (**no `pip install`, no internet access, no external CDN calls**).

---

## Key Capabilities

1. **Strict Public Extension Whitelist (NO Blacklisting)**
   - **Standard Web Profile (`default_policy.json`)**: Permits only `.html`, `.js`, `.css`, `.jsp` (CISO Core Baseline) plus images (`.png`, `.jpg`, `.jpeg`, `.gif`, `.ico`, `.webp`, `.bmp`, `.avif`, `.svg` — with active SVG `<script>`/`on*=` detection).
   - **Strict CISO Profile (`--profile strict-ciso`)**: Permits only `.html`, `.js`, `.css`, `.jsp`; flags image extensions as `NEEDS REVIEW` until confirmed in the per-application CISO Approved Extension Register.
   - **Everything else** in public folders (`.pdf`, `.txt`, `.zip`, `.war`, `.xml`, `.properties`, `.jrxml`, `.csv`, `.map`, extensionless files, `.jsp_26_backup`, `.bak`, `~`, etc.) is flagged as a finding.
2. **Backup & Temporary File Detection Everywhere**
   - Detects backups across **both public and protected** (`WEB-INF/`, `META-INF/`) folders, including compound suffixes (`login.jsp_26_backup`, `app.js~`, `web.xml.old`) and date-stamped copies (`login_2026_backup.jsp`).
3. **JAR-Aware Inspection (First-Party vs. Third-Party)**
   - Inspects `.jar`, `.war`, `.zip`, `.ear`, `.tar`, `.tar.gz`, and `.tgz` **safely in-memory** (never extracts untrusted archives to disk — Zip Slip safe + Zip Bomb limits).
   - Separates findings into:
     - **Your Files (Editable)** — public files, configs, loose patch files, and **first-party JARs** (matched by `--first-party-jar`, `first_party_jar_patterns`, or `META-INF/MANIFEST.MF` vendor) → **`FAIL` / `DO NOT DEPLOY`**.
     - **Third-Party JAR Internals (Read-Only)** — vendor/framework JAR property/config/key files you cannot directly modify → **`NEEDS REVIEW`** (advisory, clearly split in the report).
4. **Smart Credentials & 32-Hex Analysis (Strict Redaction)**
   - Empty templates (`database.password=`) and env placeholders (`${DB_PASSWORD}`) pass cleanly.
   - 32-character hex strings run both the **printable ASCII decode test** and **cross-file reuse test** (via irreversible SHA-256 fingerprints).
   - **Never prints raw secrets** in HTML, JSON, CSV, diff output, or console logs.
5. **UpGuard-Inspired Offline HTML Report**
   - Posture Score (0–100, Grade A–F) & unmistakable Decision Gate: **`READY TO DEPLOY`**, **`NEEDS REVIEW`**, or **`DO NOT DEPLOY`**.
   - Per-category **`PASS` / `FAIL` / `NEEDS REVIEW` / `N/A`** scorecard mapped to YSP chapters, PCI DSS v4.0.1, ISO 27001:2022, OWASP ASVS/WSTG, and CWE.
   - Explicit **What Was Scanned vs. What Was Not Scanned** section (including `.class` bytecode, binary assets, password-protected keystores, size/depth limits, and out-of-static-scope post-deploy checks).
   - Auto-populated **25-item Mandatory YSP Production Deployment Checklist** (Table 14-1) with print-ready sign-off block.
   - **Separate collapsible SHA-256 Hashes dropdown** below the main report with search, scope filter, copy buttons, manifest match status, and CSV export.
   - Print/PDF-optimized stylesheet + client-side Findings CSV, Hashes CSV, and JSON downloads.

---

## Quick Start

### Windows (PowerShell)
```powershell
py deploy_guard.py scan "D:\staging\REL-2026-123\customerone" `
  --app CustomerOne `
  --ref REL-2026-123 `
  --reviewer "Release Engineer" `
  --manifest "D:\staging\REL-2026-123\customerone.sha256" `
  --baseline "D:\prod-baseline\customerone" `
  --out-dir "D:\staging\REL-2026-123\evidence" `
  --csv
```

### Oracle Linux (Staging Server)
```bash
python3 deploy_guard.py scan /app/staging/REL-2026-123/customerone \
  --app CustomerOne \
  --ref REL-2026-123 \
  --reviewer "AMS Team" \
  --manifest /app/staging/REL-2026-123/customerone-REL-2026-123.sha256 \
  --baseline /app/tomcat/customerone/webapps/customerone \
  --out-dir /app/staging/REL-2026-123/evidence \
  --csv
```

### Scan Profiles & Options
| Flag | Purpose |
| --- | --- |
| `--profile standard-web` | Default: `.html, .js, .css, .jsp` + approved images allowed in public folders |
| `--profile strict-ciso` | Strict YSP baseline: only `.html, .js, .css, .jsp` allowed; images marked `NEEDS REVIEW` |
| `--policy policies/custom.json` | Custom organization/application policy JSON |
| `--mode auto\|webapp\|patch\|config` | `config` mode skips public-extension checks for pure config-only patches |
| `--first-party-jar "myapp-*"` | Mark matching JAR filename(s) as editable first-party JARs (repeatable) |
| `--exceptions exceptions.json` | Apply approved, time-bounded CISO exceptions (auto-ignores expired rules) |
| `--manifest file.sha256` | Verify SHA-256 digests against Delivery Team manifest |
| `--baseline /path/to/prod` | Generate redacted unified diff against current production configs |
| `--no-jars` | Skip inspecting JAR internals (not recommended) |
| `--csv` | Also write standalone Findings CSV and Hashes CSV files |

---

## CI/CD & Automation Exit Codes

| Exit Code | Decision | Action |
| :---: | --- | --- |
| `0` | **`READY TO DEPLOY`** | Proceed after manual IT/KMU & post-deploy HTTP probe checks |
| `1` | **`NEEDS REVIEW`** | Hold deployment until Release/AMS/IT-KMU reviews flagged items |
| `2` | **`DO NOT DEPLOY`** | Stop deployment immediately (YSP Ch. 13); notify CISO for secret issues |
| `3` | Execution / input error | Check target path, policy JSON, or flags |

---

## Project Layout

```text
ysp-deploy-guard/
├── deploy_guard.py               # CLI entry point
├── deployguard/
│   ├── config.py                 # Policy profiles & exception register
│   ├── models.py                 # Report, finding, category & inventory models
│   ├── redactor.py               # Guaranteed secret redaction + 32-hex analyzer
│   ├── rules.py                  # Whitelist, backup, secrets, keys, client & red-flag rules
│   ├── scanner.py                # Safe in-memory directory/archive/JAR scanner
│   ├── evaluator.py              # Scorecard, grade, decision gate & 25-item checklist
│   ├── reporter_html.py          # Offline UpGuard-inspired HTML report generator
│   ├── reporter_json.py          # JSON & CSV report writers
│   └── cli.py                    # CLI argument parser & console summary
├── policies/
│   ├── default_policy.json       # Standard Web Profile (core + images)
│   ├── strict_ciso_policy.json   # Strict CISO 4-extension baseline
│   └── exceptions.example.json   # Time-bounded exception template
├── tests/test_deploy_guard.py    # Automated unit test suite
├── create_sample_demo.py         # Synthetic demo package & report generator
└── sample_reports/               # Example HTML, JSON, and CSV outputs
```

---

## Running Tests & Demo

```powershell
py -m unittest discover -s tests -v
py create_sample_demo.py
```

Open `sample_reports\deployguard_CustomerOne_REL-2026-123.html` in any browser to review the interactive UpGuard-style report.
