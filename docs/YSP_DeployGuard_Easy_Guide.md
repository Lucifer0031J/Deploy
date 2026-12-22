# YSP DeployGuard — Simple Scan Guide
### What We Check, How Our Logic Works, and What Every Result Means

**Based on:** *YSP Production Deployment Security Guidelines v1.0 (10 December 2026)*  
**For:** Release Team, AMS Team, Delivery Team, IT/KMU, and Management  
**Language:** Plain, easy English — anyone can read and follow it.

---

## 1. What Is This Tool? (In 1 Minute)

Before any app patch, update, or settings change goes to Production, **YSP DeployGuard** checks the whole package automatically.

Think of it like an **airport security scanner** for our deployment folder:
- It checks every file name, file type, and folder.
- It reads inside settings files, web pages, and JAR files (safely, without unpacking dangerous ZIPs to disk).
- It checks for forgotten backup files, files with dates in their names, hidden passwords, wrong key files, and unsafe settings.
- It gives **one clear answer** at the top:
  - **READY TO DEPLOY** (Green) — Safe to move ahead (just finish the quick manual checks).
  - **NEEDS REVIEW** (Yellow) — Hold for a quick human check before going live.
  - **DO NOT DEPLOY** (Red) — Stop right away. Fix the issues first.

> **Important Promise:** This tool **never** shows real passwords, API keys, or secret values anywhere in the report, CSV, JSON, or screen output.

---

## 2. How the Final Decision Works

| Final Decision | When Does It Happen? | What Should the Team Do? | Exit Code |
| --- | --- | --- | :---: |
| **READY TO DEPLOY** | Zero `FAIL` issues AND zero `NEEDS REVIEW` issues. | Complete manual IT/KMU & after-deploy browser checks, then deploy. | `0` |
| **NEEDS REVIEW** | Zero `FAIL` issues, but at least one `NEEDS REVIEW` item (for example: a date in a filename, a 32-hex code needing IT/KMU check, or a property inside a vendor JAR). | Do not guess. Check the item with Release / AMS / IT-KMU, record the answer, then approve or fix. | `1` |
| **DO NOT DEPLOY** | One or more blocking `FAIL` issues in our files. | **Stop immediately.** Do not deploy partially. Fix all issues (and inform **Nelby Joseph** if Delivery sent any real password/secret), then scan again. | `2` |

Each of the **11 security areas** also gets its own clear badge: **PASS**, **FAIL**, **NEEDS REVIEW**, or **N/A** (if not present), plus a score out of 100 and a Letter Grade (`A` to `F`).

---

## 3. Everything We Check & How Our Logic Works

Here is every single check in plain English:

### Check 1 — Allowed File Types in Public Folders (**Allow-List, NOT Black-List**)
- **Why this matters:** Anyone on the internet can try to download files inside the public folder of the app. We do **not** try to guess every bad file type (that is a blacklist and always misses something). Instead, we keep a **short list of allowed types (a whitelist)** and flag **everything else**.
- **Public vs. Protected folders:**
  - **Protected folders:** `WEB-INF/` and `META-INF/` (Tomcat blocks browsers from opening files inside these).
  - **Public folders:** Everything else in the app folder.
- **Our logic:**
  - **Standard Web Profile (default):** Only allows:
    - Core web files: `.html`, `.js`, `.css`, `.jsp`
    - Approved images: `.png`, `.jpg`, `.jpeg`, `.gif`, `.ico`, `.webp`, `.bmp`, `.avif`, `.svg`
  - **Strict CISO Profile (`--profile strict-ciso`):** Only allows `.html`, `.js`, `.css`, `.jsp`. Even images are marked **NEEDS REVIEW** so the team confirms they are on Nelby Joseph's approved list (YSP Sec. 5.5).
  - **Anything else** (`.pdf`, `.txt`, `.zip`, `.war`, `.tar`, `.gz`, `.xml`, `.properties`, `.yml`, `.json`, `.csv`, `.xlsx`, `.sql`, `.log`, `.jrxml`, `.jasper`, `.map`, files with **no extension**, or weird endings like `.jsp_26_backup`) → **`FAIL`**.
  - **Uppercase `.JSP` check:** On Linux Tomcat, `Login.JSP` is treated differently from `login.jsp` and can leak raw code! So uppercase `.JSP` is flagged as **`NEEDS REVIEW`**.

### Check 2 — Backup Files, Old Copies, Date-Named Files & Extra Files
- **Why this matters:** If someone leaves `login.jsp_26_backup` in a public folder, Tomcat sends the raw source code (including SQL and logic) directly to the browser. Even inside `WEB-INF/`, old backups, logs, and ZIPs should never go to Production.
- **Our logic (checked in BOTH public AND protected folders):**
  1. **Clear backup / temp endings → `FAIL`** (`CRITICAL` in public, `MEDIUM` in protected):
     - `.bak`, `.bak1`, `.old`, `.orig`, `.tmp`, `.temp`, `.swp`, `.swo`, `.save`, `.bkp`, `.copy`, `~`, `_backup`, `-backup`, `.backup`, `copy of ...`, `(1)`, or anything tacked after a web extension like `login.jsp_26_backup` or `web.xml.old`.
     - Words like `_bak`, `_old`, `_orig`, `_backup`, `_copy`, `_tmp` placed *before* the extension (example: `login_copy.jsp`, `login_old.jsp`, `login_2026_backup.jsp`).
  2. **Dates inside file names → `NEEDS REVIEW`:**
     - Checks for real calendar dates anywhere in the file name:
       - `2026-12-22`, `2026_12_22`, `20261222`
       - `22-12-2026`, `22122026`, `221226`
       - `22Dec2026`, `22_Dec_2026`, `Dec2026`, `2026_Dec`, `10dec`
     - **Smart rule:** Library version numbers like `jquery-3.7.1.min.js` or words like `may_banner.png` are **NOT** falsely flagged as dates.
  3. **Extra copy words → `NEEDS REVIEW`:**
     - Words like `backup`, `old`, `archive`, `final`, `latest`, `previous`, `prev`, `temp` inside a file or folder name.
  4. **Unnecessary file types inside `WEB-INF/` or `META-INF/` → `FAIL`** (YSP Sec. 4.5):
     - `.sql`, `.log`, `.zip`, `.tar`, `.gz`, `.tgz`, `.war`, `.ear`, `.csv`, `.pdf`, `.xlsx`, `.xls`, `.doc`, `.docx`, `.map`.

#### Quick Examples: Will This File Name Be Flagged?

| Example File Name | Where | Result | Why (Simple Answer) |
| --- | --- | --- | --- |
| `login.jsp` | Public | **PASS** | Approved file type, clean name |
| `logo.png` | Public | **PASS** *(Standard)* / **NEEDS REVIEW** *(Strict)* | Approved image register |
| `jquery-3.7.1.min.js` | Public | **PASS** | Normal library version (`3.7.1` is not a date) |
| `may_banner.png` | Public | **PASS** | Normal word, not a date |
| `login.jsp_26_backup` | Public | **FAIL** *(Critical)* | Not on whitelist + backup copy |
| `login_2026_backup.jsp` | Public | **FAIL** *(Critical)* | Backup word before `.jsp` |
| `login_copy.jsp` | Public | **FAIL** *(Critical)* | Copy word before `.jsp` |
| `login_2026-12-22.jsp` | Public | **NEEDS REVIEW** *(Medium)* | Has a date in the name — check if old backup |
| `login_22122026.jsp` | Public | **NEEDS REVIEW** *(Medium)* | Has a date (`22122026`) in the name |
| `login_221226.jsp` | Public | **NEEDS REVIEW** *(Medium)* | Has a date (`221226`) in the name |
| `login_22Dec2026.jsp` | Public | **NEEDS REVIEW** *(Medium)* | Has a date (`22Dec2026`) in the name |
| `2026-12-22_home.html` | Public | **NEEDS REVIEW** *(Medium)* | Starts with a date |
| `login_final.jsp` | Public | **NEEDS REVIEW** *(Medium)* | Has the word `final` — check if leftover copy |
| `notes.txt` | Public | **FAIL** *(High)* | `.txt` is not allowed in public folder |
| `statement.pdf` | Public | **FAIL** *(High)* | PDF is never allowed in public folder |
| `web.xml` | Public | **FAIL** *(Critical)* | Settings file placed in public folder (should be in `WEB-INF/`) |
| `Makefile` *(no extension)* | Public | **FAIL** *(High)* | No extension — not on whitelist |
| `dump.sql` | `WEB-INF/` | **FAIL** *(High)* | Database script does not belong in Production |
| `debug.log` | `WEB-INF/` | **FAIL** *(High)* | Log file does not belong in Production |
| `old_build.zip` | `WEB-INF/` | **FAIL** *(High)* | Archive does not belong in Production |
| `invoice.jrxml` | `WEB-INF/reports/` | **NEEDS REVIEW** *(Low)* | Allowed inside `WEB-INF/` only if purpose is confirmed |
| `invoice.jrxml` | Public | **FAIL** *(High)* | Report file is never allowed in public folder |
| `reports/jrxml/` *(folder)* | Public | **FAIL** *(High)* | `jrxml` folder is never allowed in public folder |

### Check 3 — Passwords, API Keys & Tokens in Our Files
- **Why this matters:** Hard-coded passwords in settings or web code can be stolen by attackers or anyone reading the package.
- **Our logic:**
  - Checks `.properties`, `.yml`/`.yaml`, `.xml` (including `context.xml`, `server.xml`, `web.xml`, `log4j2.xml`), `.json`, `.conf`/`.cfg`/`.ini`, `.env`, `.js`, `.jsp`, `.html`, `.sh`, `.bat`, `.ps1`, and `.sql`.
  - Looks for key names like `password`, `passwd`, `pwd`, `secret`, `api.key`, `api.secret`, `jwt.secret`, `client.secret`, `storepass`, `keypass`, `access.key`, `token`, etc.
  - Also looks for known token shapes even without a key name: AWS keys (`AKIA...`), GitHub/Slack/Google keys, JWT tokens (`eyJ...`), passwords inside URLs (`https://user:pass@host`), and JDBC strings containing `password=`.
  - **No false alarms on clean templates (YSP Ch. 8):**
    - `database.password=` (empty) → **PASS** (good! IT/KMU will fill it later)
    - `database.password=${DB_PASSWORD}` (placeholder variable) → **PASS**
    - Non-secret names like `password.min.length=8` or `token.header.name=Authorization` → **PASS**
  - **Browser-side code (`.js`, `.html`, `.jsp`):** ANY secret or API key inside a public browser file → **`FAIL` (Critical)** even if it looks encrypted!

### Check 4 — 32-Character Hex Codes (Special YSP Rule)
- **Why this matters:** A 32-character hex code (example: `A1B2...F90`) might be safely encrypted — OR it could just be a normal password converted to hex, an MD5 hash, a reused secret, or a value supplied by the Delivery Team instead of IT/KMU (YSP Sec. 7.3 & Ch. 8).
- **Our logic (3 automatic tests):**
  1. **Readable-text decode test:** We convert the 32 hex letters back into bytes *in memory* (never printed!). If 14 or more of the 16 bytes are normal readable letters/digits → **`FAIL` (Critical)** (*"This is just a plain password written in hex, NOT real encryption!"*).
  2. **Reuse test:** We compare a one-way fingerprint of every 32-hex value across all files. If the exact same value appears in two different settings or files → **`FAIL` (High)** (*"Same hidden value reused in multiple places!"*).
  3. **Source check:** If it is not plain text and not reused → **`NEEDS REVIEW` (High)** (*"Please confirm with IT/KMU that IT/KMU created this value — NOT the Delivery Team."*).
- Wrapped values like `ENC(...)` or `VAULT(...)` are also marked **`NEEDS REVIEW`** so the team confirms IT/KMU supplied them.

### Check 5 — JAR Files: Our Files vs. Third-Party JARs
- **Why this matters:** Java apps contain lots of `.jar` library files inside `WEB-INF/lib/`. Those JARs can have `.properties` or `.xml` files inside them that contain sample/default passwords or keys. **Your team cannot edit third-party vendor JARs**, so blindly failing the release on them would block every deployment!
- **Our logic:**
  - We open `.jar` files **in memory** (never extracted to disk) and check the `.properties`, `.yml`, `.xml`, `.pem`, `.key`, and backup-named files inside.
  - We decide who owns the JAR using:
    1. File name patterns (for example `ysp-*`, `customerone*`, `yalamanchili*`, or anything you pass with `--first-party-jar`).
    2. The vendor name inside `META-INF/MANIFEST.MF` inside the JAR.
  - **First-Party JAR (Ours — We can fix it):** Findings count as **`FAIL`** and stop deployment just like loose config files.
  - **Third-Party JAR (Vendor/Library — Cannot edit directly):** Findings go into their own **Third-Party JAR Files** box and are marked **`NEEDS REVIEW`** (NOT automatic `DO NOT DEPLOY`). Release/AMS checks whether it is just a harmless vendor example or needs vendor/CISO action.

### Check 6 — Private Keys, Certificates & Keystores
- **Our logic (YSP Ch. 9):**
  - `.key`, `.der`, `.pvk`, `.ppk`, `id_rsa`, `id_dsa` → **`FAIL` (Critical)** (not allowed format).
  - Any `.pem`, `.crt`, `.cer`, or text file containing `-----BEGIN ... PRIVATE KEY-----` → **`FAIL` (Critical)** (in third-party JARs: high-priority **`NEEDS REVIEW`**).
  - `.p12` / `.pfx` / `.jceks` in a **public** folder → **`FAIL` (Critical)**.
  - `.p12` / `.pfx` / `.jceks` in a **protected** folder → **`NEEDS REVIEW`** (format is approved, but contents are password-protected so IT/KMU must verify with `keytool` and check file permissions).

### Check 7 — PDF Files & Report Definitions (`.jrxml` / `.jasper`)
- **Our logic (YSP Ch. 10):**
  - Any `.pdf`, `.jrxml`, or `.jasper` file in a **public** folder → **`FAIL` (High)**.
  - Any folder named `jrxml/` in a **public** folder → **`FAIL` (High)**.
  - `.jrxml` / `.jasper` inside a **protected** folder (like `WEB-INF/reports/`) → **`NEEDS REVIEW` (Low)** (allowed when confirmed needed).

### Check 8 — Risky Production Settings ("Red Flags")
- **Our logic (YSP Table 6-1):** Flags unsafe settings in config files:
  - `DEBUG` or `TRACE` logging turned on (`logging.level.root=DEBUG`)
  - SQL logging turned on (`show-sql=true`)
  - SSL/TLS certificate checking turned off (`trustAll=true`, `ssl.verify=false`, `ALLOW_ALL`) → **`FAIL`**
  - Admin/Actuator pages open to everyone (`management.endpoints.web.exposure.include=*`)
  - Open CORS (`allowedOrigins=*`)
  - Test/demo/login-skip flags or test users (`demo.enabled=true`, `test.user=admin`) → **`FAIL`**
  - Stack traces or debug mode turned on
  - UAT / SIT / DEV / `localhost` URLs inside Production settings
  - Session timeout longer than **30 minutes** (example: `1440` minutes)

### Check 9 — Browser-Side File Safety (`.jsp`, `.js`, `.html`, `.svg`)
- **Our logic (YSP Sec. 5.4–5.5):**
  - Test or debug pages like `test.jsp`, `debug.jsp`, `info.jsp`, `snoop.jsp` → **`NEEDS REVIEW`**
  - HTML comments (`<!-- ... -->`) in JSP/HTML containing words like `password`, `admin`, `TODO`, `secret`, `jdbc`, `sql` (remember: HTML comments are sent to the browser! Only `<%-- --%>` JSP comments stay hidden on the server!) → **`NEEDS REVIEW`**
  - Internal office/server IP addresses (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`) in `.js`/`.html`/`.jsp` → **`NEEDS REVIEW`**
  - `DEBUG = true` in JavaScript → **`NEEDS REVIEW`**
  - `console.log(...)` printing words like `token`, `password`, `secret` → **`NEEDS REVIEW`** *(could be a harmless error message like `"Invalid password"` or a real variable — check the line)*
  - A `.js` file that actually looks like renamed CSV data → **`NEEDS REVIEW`** *(could be exported data or a generated JS list — open and check)*
  - An `.svg` image containing hidden JavaScript (`<script>`, `javascript:`, `onload=`) → **`FAIL`**

### Check 10 — Upload, Export, Log & Temp Folder Paths
- **Our logic (YSP Ch. 11):**
  - If settings like `upload.dir`, `export.path`, `report.output`, `java.io.tmpdir`, or log `fileName` point inside a public `/webapps/` folder → **`FAIL`** (users might be able to download customer files or logs).

### Check 11 — Package Safety, Hidden Files, Links & Checksums
- **Our logic (YSP Sec. 4.3 & 4.5):**
  - **Unsafe ZIP/WAR paths (Zip Slip):** If a file inside an archive tries to jump out using `../../` or `/etc/...`, we **never extract it** and immediately mark **`FAIL` (Critical)**.
  - **Zip Bomb protection:** Safe limits on file size, compression ratio, total bytes, entry count, and nesting depth so a malicious archive cannot crash the machine.
  - **Shortcut links (Symlinks):** Never followed; flagged as **`FAIL` (High)**.
  - **Hidden & VCS files:** `.git/`, `.svn/`, `.env`, `.htaccess`, `.DS_Store`, `Thumbs.db` → **`FAIL`**.
  - **SHA-256 Delivery list check (`--manifest`):** Compares every file's hash against the Delivery Team's list. Any mismatch → **`FAIL` (Critical)**.
  - **Comparison with live Production (`--baseline`):** Shows line-by-line what changed in settings files — with all passwords hidden!

---

## 4. What We DO Scan vs. What We DO NOT Scan

To keep the report honest and audit-ready, **every report lists both sides clearly**:

| Scanned Automatically | NOT Scanned Automatically (and Why) |
| --- | --- |
| Every file discovered (name, location, size, SHA-256 hash) | **Compiled `.class` Java files** — hashed and name-checked, but bytecode is not decompiled. |
| Public folder files against the strict whitelist | **Binary images, fonts, PDFs, Office docs** — hashed and type-checked, but pixel/binary bytes are not text-read. |
| Protected `WEB-INF/` and `META-INF/` files | **Password-protected keystores (`.p12`, `.jceks`) & encrypted ZIPs** — password is never given to the tool; IT/KMU checks with `keytool`. |
| Text, settings, scripts, HTML/JSP/JS/SVG/XML/PEM files | **Files over size/depth/safety limits & shortcut links** — skipped safely so the scanner cannot hang or escape folders. |
| `.jar`, `.war`, `.zip`, `.tar`, `.tar.gz` opened safely in memory | **Live website HTTP checks (404/403 tests)** — must be run after deployment against the real URL (YSP Sec. 14.1). |
| Baseline config diff (when `--baseline` is provided) | **Files created while the app runs** (uploads/logs/PDFs) — checked after smoke testing with `find -newer` & Wazuh FIM. |
| Manifest checksum match (when `--manifest` is provided) | **Linux folder permissions & IT/KMU secret source** — must be confirmed on the target Linux server and with IT/KMU. |

---

## 5. How Our Separate Hashes Dropdown Works

At the **very bottom** of the HTML report, there is a clean **collapsed dropdown** called **File Integrity & SHA-256 Hashes Inventory**:
- Kept closed by default so the main report stays clean and easy to read.
- Click to expand and see the exact **SHA-256 fingerprint** of every scanned file.
- Includes a **search box**, **scope dropdown** (Public, Protected, Config, First-Party JAR, Third-Party JAR), **one-click Copy button**, **Manifest match badge**, and **Download Hashes CSV** button.

---

## 6. How to Run the Tool (Simple Commands)

### Windows (PowerShell)
```powershell
py deploy_guard.py scan "D:\staging\REL-2026-123\customerone" --app CustomerOne --ref REL-2026-123 --csv
```

### Oracle Linux
```bash
python3 deploy_guard.py scan /app/staging/REL-2026-123/customerone --app CustomerOne --ref REL-2026-123 --csv
```

### Extra Useful Options
- `--profile strict-ciso` → Allow only `.html`, `.js`, `.css`, `.jsp` in public folders (flag images for approval).
- `--mode config` → Use when scanning a **settings-only patch** (no web root).
- `--manifest file.sha256` → Verify the package matches the Delivery Team's SHA-256 list.
- `--baseline /path/to/prod` → Show what changed compared to current Production settings (passwords hidden).
- `--exceptions exceptions.json` → Apply time-limited CISO-approved exceptions (expired ones automatically turn back into warnings!).
- `--first-party-jar "myapp-*"` → Tell the tool which JARs belong to your team (editable).

---

## 7. What To Do If You Get `DO NOT DEPLOY` or `NEEDS REVIEW` (YSP Ch. 13)

1. **Stop** — Do not deploy the package (not even part of it).
2. **Share the report** — Send the HTML report (never copy real passwords into email, chat, or tickets!).
3. **Call Nelby Joseph immediately** — Required if Delivery sent any real password, API key, 32-hex secret, or private key.
4. **Fix the problem** — Delivery removes bad/backup/extra files and sends a clean template; IT/KMU fills in (and rotates, if exposed) Production secrets.
5. **Re-scan the whole new package** — Run DeployGuard again on the fixed package (not just the single failed file).
6. **Deploy only after approval** — Proceed once the decision is clean (or approved exceptions are recorded) and the Team Lead signs off on the 25-item checklist inside the report.

---

## 8. How This Matches the YSP Guideline Document

| YSP Guideline Chapter | Covered by YSP DeployGuard? |
| --- | --- |
| **Ch. 3** — Public vs. Protected folders | Yes (automatic separation + Tomcat case check) |
| **Ch. 4** — Package intake, SHA-256, Zip Slip, prohibited files, symlinks | Yes (in-memory scan, manifest check, Zip Slip/Bomb guard, hidden/symlink checks) |
| **Ch. 5** — Public folder allow-list & content review | Yes (strict whitelist only + JS/JSP/HTML/SVG content checks + strict CISO profile) |
| **Ch. 6** — Configuration review, red flags & baseline diff | Yes (all Table 6-1 red flags + redacted `--baseline` diff) |
| **Ch. 7** — No clear-text secrets & 32-hex checks | Yes (clear-text, token patterns, hex decode test, reuse test, strict redaction) |
| **Ch. 8** — Secrets only from IT/KMU | Yes (blank templates pass; populated values flagged for IT/KMU check/escalation) |
| **Ch. 9** — Private keys & keystores | Yes (`.key`/`.der`/PEM private keys blocked; `.p12`/`.jceks` verified for location) |
| **Ch. 10** — JRXML & PDF files | Yes (blocked in public folders + `jrxml/` folder check + protected folder review) |
| **Ch. 11** — Runtime upload/temp/log paths | Yes (config path checks + post-deploy reminder in Not Scanned list) |
| **Ch. 13** — Issue handling workflow | Yes (report shows stop decision, no raw secrets, escalation steps) |
| **Ch. 14** — 25-item checklist & HTTP probes | Yes (auto-populated Table 14-1 checklist + sign-off block + manual probe reminder) |
| **Ch. 16** — Compliance mapping | Yes (PCI DSS v4.0.1, ISO 27001:2022, OWASP ASVS/WSTG, CWE tags on findings) |

---

*Key Contact (from YSP Guidelines v1.0):* **Nelby Joseph**, Chief Information Security Officer — `nelby.joseph@yalamanchili.com.sg` | `+61 423 881 833`
