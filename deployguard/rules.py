"""Detection rules aligned with YSP Production Deployment Security Guidelines v1.0."""

import re
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple

from .config import Policy
from .redactor import analyze_hex32, mask_value, short_fingerprint


# Compliance mappings directly grounded in YSP Document Chapter 16 (Table 16-1)
COMPLIANCE_MAP = {
    "ext_allowlist": {
        "PCI DSS v4.0.1": "2.2",
        "ISO 27001:2022": "A.8.9",
        "OWASP": "ASVS V12.5.1 / WSTG-CONF-03, CONF-04",
        "CWE": "CWE-530, CWE-552",
    },
    "backup_files": {
        "PCI DSS v4.0.1": "2.2",
        "ISO 27001:2022": "A.8.9",
        "OWASP": "ASVS V12.5.1 / WSTG-CONF-04",
        "CWE": "CWE-530, CWE-552",
    },
    "secrets": {
        "PCI DSS v4.0.1": "8.6.2, 8.3.2, 6.5.4",
        "ISO 27001:2022": "A.5.17, A.8.24, A.5.3",
        "OWASP": "ASVS V2.10.4, V6.4.1",
        "CWE": "CWE-798, CWE-260",
    },
    "hex32": {
        "PCI DSS v4.0.1": "6.5.4, 8.6.2",
        "ISO 27001:2022": "A.5.3, A.8.24, A.8.31",
        "OWASP": "ASVS V6.4.1",
        "CWE": "CWE-321, CWE-798",
    },
    "keys": {
        "PCI DSS v4.0.1": "3.6, 3.7",
        "ISO 27001:2022": "A.8.24",
        "OWASP": "ASVS V6.4.2",
        "CWE": "CWE-321, CWE-522",
    },
    "config_redflags": {
        "PCI DSS v4.0.1": "2.2, 6.5.1, 6.5.6",
        "ISO 27001:2022": "A.8.9, A.8.32, A.8.33",
        "OWASP": "ASVS V14.1",
        "CWE": "CWE-16, CWE-489",
    },
    "client_side": {
        "PCI DSS v4.0.1": "6.5.6",
        "ISO 27001:2022": "A.8.28",
        "OWASP": "ASVS V2.10.4, V14.3",
        "CWE": "CWE-540, CWE-615",
    },
    "reports_pdf": {
        "PCI DSS v4.0.1": "2.2",
        "ISO 27001:2022": "A.8.9, A.8.28",
        "OWASP": "ASVS V12.4.1, V12.5.1",
        "CWE": "CWE-552, CWE-200",
    },
    "runtime_paths": {
        "PCI DSS v4.0.1": "2.2",
        "ISO 27001:2022": "A.8.9, A.8.28",
        "OWASP": "ASVS V12.4.1",
        "CWE": "CWE-552",
    },
    "integrity": {
        "PCI DSS v4.0.1": "6.5.1, 11.5.2",
        "ISO 27001:2022": "A.8.16, A.8.32",
        "OWASP": "ASVS V14.2",
        "CWE": "CWE-22, CWE-354",
    },
    "third_party_jar": {
        "PCI DSS v4.0.1": "6.3.2, 8.6.2",
        "ISO 27001:2022": "A.8.24, A.8.28",
        "OWASP": "ASVS V14.2",
        "CWE": "CWE-798, CWE-1395",
    },
}


# ---------------------------------------------------------------------------
# Backup & temporary file patterns
# ---------------------------------------------------------------------------

_STRONG_BACKUP_SUFFIX_RE = re.compile(
    r"(?i)("
    r"\.(?:bak\d*|old\d*|orig|tmp|temp|swp|swo|swn|save|sav|copy|bkp|bk|backup\d*|dist|rej|patch|dpkg-old|rpmsave|rpmorig)$"
    r"|~$"
    r"|[_.-](?:bak\d*|old\d*|orig|backup\d*|bkp|tmp|temp|copy)$"
    r"|_(?:\d{2,4})?backup\b"
    r"|backup[_.-](?:\d+|old|copy|file)"
    r"|\.(?:jsp|jspx|html|htm|js|css|xml|properties|yml|yaml|conf|cfg)[_.-](?!min\b|bundle\b|chunk\b|prod\b|map\b).+"
    r"|copy\s+of\s+"
    r"|\(\d+\)\.[a-z0-9]+$"
    r")"
)

_WEAK_BACKUP_NAME_RE = re.compile(
    r"(?i)(?:^|[/\\._-])(backup|old|archive|bak|temp|orig|bkp|copy|final|latest|previous|prev)(?:$|[/\\._-])"
)

_BACKUP_EXTENSION_BEFORE_APPROVED_RE = re.compile(
    r"(?i)[_.-](?:bak\d*|old\d*|orig|backup\d*|bkp|copy\d*|tmp|temp)\.(?:jsp|jspx|html|htm|js|css|xml|properties|yml|yaml)$"
)

# Comprehensive calendar-aware date patterns anywhere in filename stem:
# Matches: 2026-12-22, 2026_12_22, 20261222, 22-12-2026, 22122026, 221226,
#          22Dec2026, 22_Dec_2026, Dec2026, Dec_2026, 2026_Dec, 10dec, etc.
# Does NOT match library semvers like jquery-3.7.1.min.js.
_MONTH_NAME = r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
_DATED_FILENAME_RE = re.compile(
    r"(?i)(?:^|[_.\-\s])("
    r"(?:19|20)\d{2}[_.\-]?(?:0[1-9]|1[0-2])[_.\-]?(?:0[1-9]|[12]\d|3[01])"   # YYYY-MM-DD / YYYYMMDD
    r"|(?:0[1-9]|[12]\d|3[01])[_.\-]?(?:0[1-9]|1[0-2])[_.\-]?(?:19|20)\d{2}"  # DD-MM-YYYY / DDMMYYYY
    r"|(?:0[1-9]|[12]\d|3[01])[_.\-](?:0[1-9]|1[0-2])[_.\-]\d{2}"             # DD-MM-YY
    r"|(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:2[0-9]|3[0-9])"             # DDMMYY (2020-2039)
    r"|(?:2[0-9]|3[0-9])(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"             # YYMMDD (2020-2039)
    rf"|(?:0?[1-9]|[12]\d|3[01])[_.\-]?{_MONTH_NAME}[_.\-]?(?:(?:19|20)?\d{{2}})?"  # 22Dec2026, 22_Dec_2026, 10dec
    rf"|{_MONTH_NAME}[_.\-]?(?:0?[1-9]|[12]\d|3[01])?[_.\-]?(?:19|20)\d{{2}}" # Dec2026, Dec_22_2026
    rf"|(?:19|20)\d{{2}}[_.\-]{_MONTH_NAME}"                                  # 2026_Dec
    r")(?=$|[_.\-\s])"
)

# Extensions prohibited everywhere including WEB-INF/META-INF (YSP Sec. 4.5 cmd #3 & Table 4-1)
_PROHIBITED_PROTECTED_EXTS = {
    ".sql", ".log", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz",
    ".war", ".ear", ".rar", ".7z", ".csv", ".pdf", ".map",
    ".xlsx", ".xls", ".doc", ".docx",
}

# Report template files allowed ONLY in protected folders (YSP Sec. 10.1) — review to confirm purpose
_PROTECTED_REPORT_EXTS = {".jrxml", ".jasper"}

# ---------------------------------------------------------------------------
# Hidden / VCS / OS metadata
# ---------------------------------------------------------------------------

_VCS_DIRS = {".git", ".svn", ".hg", ".bzr", "__macosx"}
_OS_META_FILES = {".ds_store", "thumbs.db", "desktop.ini", ".htaccess", ".htpasswd", ".env"}

# ---------------------------------------------------------------------------
# Diagnostic / test JSP filenames (YSP Table 5-2)
# ---------------------------------------------------------------------------

_TEST_JSP_RE = re.compile(
    r"(?i)^(?:test|debug|info|snoop|phpinfo|adminer|env|dump|check|status_debug|sample|demo|probe|ping_debug|temp|scratch)[a-z0-9_-]*\.(?:jsp|jspx|html)$"
)

# ---------------------------------------------------------------------------
# Keys & certificates
# ---------------------------------------------------------------------------

_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----",
    re.IGNORECASE,
)

_PROHIBITED_KEY_FILENAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
_PROHIBITED_KEY_EXTS = {".key", ".der", ".pvk", ".ppk"}
_APPROVED_KEYSTORE_EXTS = {".p12", ".pfx", ".jceks"}
_LEGACY_KEYSTORE_EXTS = {".jks"}
_CERT_EXTS = {".pem", ".crt", ".cer"}

# ---------------------------------------------------------------------------
# Secret / credential detection
# ---------------------------------------------------------------------------

# Keys that indicate sensitive credential material
_SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(?:^|[._\-\s])("
    r"pass(?:word|wd|phrase)?|pwd|"
    r"secret(?:[._-]?(?:key|token|value|id))?|"
    r"api[._-]?(?:key|secret|token)|"
    r"auth[._-]?(?:token|secret|key|pass(?:word)?)|"
    r"access[._-]?(?:key|token)|"
    r"client[._-]?(?:secret|key)|"
    r"private[._-]?key|"
    r"signing[._-]?key|"
    r"encryption[._-]?key|"
    r"crypto[._-]?key|"
    r"(?:aes|des|rsa|mac)[._-]?key|"
    r"master[._-]?key|"
    r"hmac[._-]?(?:key|secret)|"
    r"jwt[._-]?(?:secret|key)|"
    r"store(?:pass|password)|"
    r"key(?:store[._-]?)?pass(?:word)?|"
    r"truststore[._-]?pass(?:word)?|"
    r"db[._-]?pass(?:word)?|"
    r"jdbc[._-]?pass(?:word)?|"
    r"mail[._-]?pass(?:word)?|"
    r"smtp[._-]?pass(?:word)?|"
    r"ldap[._-]?pass(?:word)?|"
    r"bind[._-]?pass(?:word)?|"
    r"proxy[._-]?pass(?:word)?|"
    r"(?:refresh|session|csrf|xsrf|service|webhook|app|svc)[._-]?token|"
    r"token(?:[._-]?(?:secret|value|key))?|"
    r"bearer[._-]?token|"
    r"webhook[._-]?secret|"
    r"credential"
    r")$"
)

# Non-sensitive key names that happen to contain sensitive substrings (reduce false positives!)
_BENIGN_KEY_EXCLUSION_RE = re.compile(
    r"(?i)("
    r"password[._-]?(?:policy|pattern|regex|min|max|length|expiry|expiration|age|history|hint|label|text|msg|message|error|field|box|input|reset|url|path|link|enabled|required|validation|validator|rules|strength|complexity|format|encoder|algorithm|algo|hash|type|mode|change|expired|forgot|retry|attempt|lock|header|param|name|key[._-]?name|prompt|title|tooltip|placeholder|class|bean|ref|env|var|file|resource)|"
    r"secret[._-]?(?:name|header|param|ref|env|path|file|provider|algorithm|type|length|rotation|manager|arn|version)|"
    r"token[._-]?(?:url|endpoint|uri|path|header|prefix|type|ttl|expiry|expiration|timeout|lifetime|validity|name|param|claim|issuer|audience|format|length|class|provider|service|store|cache|enabled|validation|refresh[._-]?url|regex|separator|delimiter|chars)|"
    r"api[._-]?key[._-]?(?:header|name|param|prefix|enabled|required|length|type)|"
    r"key[._-]?store[._-]?(?:type|path|file|location|provider|alias|enabled)|"
    r"trust[._-]?store[._-]?(?:type|path|file|location|provider|alias|enabled)|"
    r"auth[._-]?token[._-]?(?:header|name|type|url)|"
    r"error[._-]?password|msg[._-]?password|label[._-]?password|lbl[._-]?password|ui[._-]?password|i18n[._-]|messages[._-]|"
    r"passwordless|bypass|passed|passport|compass|passenger|bypass[._-]|tokenizer|tokenize|tokens[._-]?count|max[._-]?tokens|secretaria|credential[._-]?(?:type|provider|helper|store|manager|source)"
    r")"
)

# Values that indicate a proper template / placeholder / env reference (YSP Ch. 8)
_PLACEHOLDER_VALUE_RE = re.compile(
    r"(?i)^(?:"
    r"\$\{[^}]+\}"  # ${DB_PASSWORD}
    r"|#\{[^}]+\}"  # #{vault.pass}
    r"|%\{[^}]+\}"  # %{ENV}
    r"|@[A-Za-z0-9_.-]+@"  # @db.password@ Maven filter token
    r"|__[A-Z0-9_]+__"  # __DB_PASSWORD__
    r"|<[^>]+>"  # <YOUR_PASSWORD>
    r"|\{\{[^}]+\}\}"  # {{db_password}}
    r"|change[._-]?me|changeme|replace[._-]?me|your[._-]?(?:password|secret|key|token)|"
    r"example|sample|dummy|placeholder|todo|tbd|n/?a|none|null|nil|undefined|redacted|masked|\*{3,}|x{4,}|"
    r"true|false"
    r")$"
)

# Exact known placeholder/template words inside values
_ENC_WRAPPER_RE = re.compile(r"^(?:ENC|VAULT|KMS|SM|JASYPT|PROTECTED|CIPHER)\s*\((.+)\)$", re.IGNORECASE)

# Key=value in .properties / .env / .conf / .ini / .cfg
_PROP_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*([=:])\s*(.*)$")

# YAML key: value
_YAML_LINE_RE = re.compile(r"^(\s*)([A-Za-z0-9_.\-\"']+)\s*:\s*(.*)$")

# XML attribute key="value" (e.g. context.xml <Resource password="..."/>)
_XML_ATTR_RE = re.compile(r"""([A-Za-z0-9_:\-\.]+)\s*=\s*(["'])(.*?)\2""")

# XML tag <password>value</password>
_XML_TAG_RE = re.compile(r"""<([A-Za-z0-9_:\-\.]+)(?:\s[^>]*)?>([^<\r\n]+)</\1>""")

# JS / JSP / Java string assignment
_JS_ASSIGN_RE = re.compile(
    r"""(?:^|[,;{}\s(])(?:(?:var|let|const)\s+)?["']?([A-Za-z0-9_.\-$]{2,64})["']?\s*[:=]\s*(["'])([^"'\r\n]{4,256})\2"""
)

# JSON "key": "value"
_JSON_KV_RE = re.compile(r'"([A-Za-z0-9_.\-]{2,64})"\s*:\s*"([^"\r\n]{1,512})"')

# High-signal standalone secret patterns (independent of key name)
_TOKEN_PATTERNS = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID detected"),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "GitHub token detected"),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "Slack token detected"),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "Google API Key detected"),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{12,}\.eyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{8,}\b"),
        "Hard-coded JWT token detected",
    ),
    (
        "URL_BASIC_AUTH",
        re.compile(r"\b(?:https?|ftp)://([A-Za-z0-9_.~\-%]+):([^\s/@\"'<>]{3,})@[A-Za-z0-9.\-]+"),
        "URL with embedded basic-auth credentials detected",
    ),
    (
        "JDBC_EMBEDDED_PASS",
        re.compile(r"(?i)jdbc:[a-z0-9:]+[^\s\"']*[;?&](?:password|pwd)=([^\s;&\"'<>]+)"),
        "JDBC connection string contains embedded password",
    ),
]

# ---------------------------------------------------------------------------
# Configuration red flags (YSP Table 6-1)
# ---------------------------------------------------------------------------

_CONFIG_RED_FLAGS = [
    (
        "CFG-DEBUG-LOG",
        re.compile(r"(?i)\b(?:logging\.level\.[a-z0-9_.*]+|log4j2?\.rootlogger|root\.level)\s*[=:]\s*['\"]?(?:DEBUG|TRACE|ALL)\b"),
        "MEDIUM",
        "Verbose DEBUG/TRACE logging enabled",
        "Set production logging level to INFO or WARN to prevent secrets, PAN fragments, or SQL from leaking to logs.",
    ),
    (
        "CFG-SHOW-SQL",
        re.compile(r"(?i)\b(?:spring\.jpa\.show-sql|hibernate\.show_sql|show[-_.]sql|format[-_.]sql)\s*[=:]\s*['\"]?true\b"),
        "MEDIUM",
        "SQL query logging enabled in configuration",
        "Disable show-sql / format_sql in production configuration.",
    ),
    (
        "CFG-TLS-BYPASS",
        re.compile(
            r"(?i)\b(?:trustAll|trust\.all|ssl\.verify|verifyServerCertificate|rejectUnauthorized|checkServerIdentity)\s*[=:]\s*['\"]?(?:true|false)\b"
        ),
        "HIGH",
        "Potential TLS certificate verification bypass",
        "Ensure TLS certificate and hostname verification remain strictly enabled in production.",
    ),
    (
        "CFG-HOSTNAME-ALLOW-ALL",
        re.compile(r"(?i)(?:ALLOW_ALL|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|InsecureSkipVerify)"),
        "HIGH",
        "Permissive TLS hostname verification configured",
        "Replace permissive hostname verifier with standard certificate hostname validation.",
    ),
    (
        "CFG-ACTUATOR-OPEN",
        re.compile(r"(?i)management\.endpoints\.web\.exposure\.include\s*[=:]\s*['\"]?\*"),
        "HIGH",
        "Unrestricted Spring Actuator management endpoints exposed",
        "Restrict management.endpoints.web.exposure.include to required endpoints only (e.g., health).",
    ),
    (
        "CFG-CORS-WILDCARD",
        re.compile(r"(?i)(?:allowed[-_.]?origins|cors\.origins|Access-Control-Allow-Origin)\s*[=:]\s*['\"]?\*"),
        "MEDIUM",
        "Permissive wildcard CORS origin configured",
        "Restrict CORS allowed origins to explicit trusted production domains.",
    ),
    (
        "CFG-TEST-DEMO",
        re.compile(r"(?i)\b(?:demo\.enabled|test\.mode|dev\.mode|mock\.enabled|bypass\.auth|skip\.auth)\s*[=:]\s*['\"]?true\b|\b(?:test|demo)[._-]?user\s*[=:]\s*['\"]?\S+"),
        "HIGH",
        "Test, demo, or login-skip setting is turned on",
        "Turn off all test/demo/login-skip settings and remove test users before moving to Production.",
    ),
    (
        "CFG-DEBUG-FLAG",
        re.compile(r"(?i)\b(?:app\.debug|debug\.mode|debug\.enabled|server\.error\.include-stacktrace)\s*[=:]\s*['\"]?(?:true|always)\b"),
        "MEDIUM",
        "Debug mode or stacktrace exposure enabled",
        "Disable debug flags and set server.error.include-stacktrace=never in production.",
    ),
    (
        "CFG-NONPROD-ENDPOINT",
        re.compile(
            r"(?i)(?:jdbc:[a-z0-9:]+|https?://)[^\s\"']*(?:uat[-_.]db|[-_.]uat\b|[-_.]sit\b|dev[-_.]db|localhost:\d+|127\.0\.0\.1:\d+)"
        ),
        "MEDIUM",
        "Potential non-production or localhost endpoint in configuration",
        "Verify endpoint points to the approved production host/service and not UAT, SIT, DEV, or localhost.",
    ),
]

_SESSION_TIMEOUT_RE = re.compile(
    r"(?i)(?:<session-timeout>\s*(\d+)\s*</session-timeout>|server\.servlet\.session\.timeout\s*[=:]\s*(\d+)(m|min|s|h)?)"
)

# Runtime file location keys (YSP Ch. 11)
_RUNTIME_PATH_KEY_RE = re.compile(
    r"(?i)(?:upload[._-]?dir|upload[._-]?path|export[._-]?dir|export[._-]?path|report[._-]?output|"
    r"report[._-]?dir|download[._-]?dir|temp[._-]?dir|java\.io\.tmpdir|file[._-]?storage|"
    r"attachment[._-]?dir|document[._-]?dir|storage[._-]?path|filename)"
)

_PUBLIC_WEBAPP_PATH_RE = re.compile(
    r"(?i)(?:/webapps/(?!.*(?:WEB-INF|META-INF))|\\webapps\\(?!.*(?:WEB-INF|META-INF)))"
)

# Client-side hygiene (YSP Table 5-2)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_SENSITIVE_COMMENT_KW_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|api[._-]?key|token|admin|todo|fixme|remove|test\s+user|jdbc|select\s+|insert\s+|update\s+|delete\s+|internal|credential|private\s+key)\b"
)
_INTERNAL_IP_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
)
_JS_DEBUG_FLAG_RE = re.compile(r"(?i)\b(?:var|let|const)?\s*DEBUG\s*[:=]\s*true\b")
_JS_CONSOLE_SECRET_RE = re.compile(
    r"(?i)console\.(?:log|debug|info|warn|error)\s*\([^)]*(?:token|pass(?:word)?|secret|apikey|api_key|credential|authorization)"
)

# SVG active content check (YSP Section 5.5 note)
_SVG_ACTIVE_RE = re.compile(
    r"(?i)(?:<script\b|<foreignObject\b|javascript:|vbscript:|\bon(?:load|error|click|mouseover|focus|animationstart)\s*=)"
)

# Detect disguised data inside .js files (e.g., customer.csv renamed to customer.js)
_JS_CSV_HEADER_RE = re.compile(
    r"(?i)^[a-z_][a-z0-9_ ]*,[a-z_][a-z0-9_ ]*,[a-z_][a-z0-9_ ]*(?:,[a-z_][a-z0-9_ ]*){1,}$"
)

# XML namespace lines to ignore for localhost / nonprod checks
_XMLNS_LINE_RE = re.compile(r"(?i)\b(?:xmlns|xsi:schemaLocation|DOCTYPE|http://www\.w3\.org|http://java\.sun\.com|http://xmlns\.jcp\.org|http://maven\.apache\.org|http://www\.springframework\.org|http://logging\.apache\.org)\b")


def get_effective_extension(filename: str) -> str:
    """Extract normalized lowercase extension safely.

    Examples:
        'login.jsp' -> '.jsp'
        'login.jsp_26_backup' -> '.jsp_26_backup'
        'login.jsp.bak' -> '.bak'
        'login.js~' -> '.js~'
        'Makefile' -> ''
        '.env' -> '.env'
        '.gitignore' -> '.gitignore'
    """
    if not filename:
        return ""
    if filename.startswith(".") and filename.count(".") == 1:
        return filename.lower()
    if filename.endswith("~"):
        return "~"
    suffix = PurePosixPath(filename).suffix.lower()
    return suffix


def is_hidden_path(rel_path: str) -> Tuple[bool, str]:
    """Return (is_hidden_or_vcs, reason)."""
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
    for part in parts[:-1]:
        pl = part.lower()
        if pl in _VCS_DIRS:
            return (True, f"Version control or OS metadata directory '{part}/'")
        if part.startswith(".") and part not in (".", ".."):
            return (True, f"Hidden directory '{part}/'")
    if parts:
        name = parts[-1]
        nl = name.lower()
        if nl in _OS_META_FILES:
            return (True, f"Sensitive/OS metadata file '{name}'")
        if name.startswith(".") and name not in (".", ".."):
            return (True, f"Hidden file '{name}'")
    return (False, "")


def check_backup_filename(rel_path: str) -> Tuple[bool, str, str]:
    """Check whether a file looks like a backup, temporary, or date-stamped copy.

    Returns (is_backup, strength, reason) where strength is:
        'strong' -> Blocking FAIL (classic backup/temp suffix like .bak, .old, _backup, ~)
        'dated'  -> NEEDS REVIEW (date in filename like 2026-12-22, 221226, 22Dec2026)
        'weak'   -> NEEDS REVIEW (words like old, backup, final, copy, prev, latest in path)
    """
    filename = PurePosixPath(rel_path.replace("\\", "/")).name
    stem = PurePosixPath(filename).stem
    if _STRONG_BACKUP_SUFFIX_RE.search(filename):
        return (
            True,
            "strong",
            f"This file name looks like a backup or temporary copy ('{filename}').",
        )
    if _BACKUP_EXTENSION_BEFORE_APPROVED_RE.search(filename):
        return (
            True,
            "strong",
            f"Backup wording or 6-8 digit stamp was found before the file extension ('{filename}').",
        )
    date_match = _DATED_FILENAME_RE.search(stem)
    if date_match:
        return (
            True,
            "dated",
            f"File name contains a date ('{date_match.group(1)}'). Please check if this is an old backup copy.",
        )
    if _WEAK_BACKUP_NAME_RE.search(rel_path.replace("\\", "/")):
        return (
            True,
            "weak",
            f"File path contains a backup/old/copy word ('{rel_path}'). Please confirm it is really needed.",
        )
    return (False, "", "")


def check_protected_unnecessary_ext(ext: str, filename: str, rel_path: str) -> Tuple[str, str, str]:
    """Check unnecessary/risky extensions inside protected folders (WEB-INF / META-INF).

    Aligned to YSP Sec. 4.5 command #3 & Sec. 10.1.
    Returns (status, severity, plain_english_reason). status is '' if allowed.
    """
    el = ext.lower()
    if el in _PROHIBITED_PROTECTED_EXTS:
        return (
            "FAIL",
            "HIGH" if el in (".zip", ".tar", ".gz", ".tgz", ".war", ".ear", ".sql", ".log") else "MEDIUM",
            f"Unnecessary file type '{el}' found inside a protected folder ('{filename}'). Backups, database scripts, logs, archives, CSV/PDF files, and source maps do not belong in Production packages (YSP Sec. 4.5).",
        )
    if el in _PROTECTED_REPORT_EXTS:
        return (
            "NEEDS_REVIEW",
            "LOW",
            f"Report template file '{filename}' is inside a protected folder. This is allowed only when needed (for example WEB-INF/reports/). Please confirm its purpose with Delivery Team (YSP Sec. 10.1).",
        )
    return ("", "", "")


def classify_public_extension(filename: str, policy: Policy) -> Tuple[str, str, str]:
    """STRICT ALLOW-LIST evaluation for public folder files (NO BLACKLISTING).

    Returns (tier, status, message):
        tier: 'core' | 'approved_asset' | 'unapproved'
        status: 'ALLOW' | 'NEEDS_REVIEW' | 'FAIL'
    """
    ext = get_effective_extension(filename)
    core = policy.core_ext_set()
    assets = policy.asset_ext_set()

    if ext in core:
        raw_ext = PurePosixPath(filename).suffix
        if raw_ext != raw_ext.lower() and raw_ext.lower() in (".jsp", ".jspx"):
            return (
                "core",
                "NEEDS_REVIEW",
                f"Extension '{raw_ext}' uses uppercase characters; on Linux Tomcat *.jsp mapping is case-sensitive and may serve raw source!",
            )
        return ("core", "ALLOW", f"Approved CISO core extension ({ext})")

    if ext in assets:
        if policy.treat_asset_extensions_as_review:
            return (
                "approved_asset",
                "NEEDS_REVIEW",
                f"Image/asset extension '{ext}' is not on the 4-extension CISO core baseline (.html, .js, .css, .jsp). Confirm CISO Approved Extension Register (YSP Sec. 5.5).",
            )
        return ("approved_asset", "ALLOW", f"Approved public image/asset extension ({ext})")

    shown_ext = ext if ext else "(no extension)"
    return (
        "unapproved",
        "FAIL",
        f"Extension '{shown_ext}' is NOT in the public folder whitelist. Only approved web/image extensions are permitted in public folders.",
    )


_NON_SECRET_KEY_ENDINGS_RE = re.compile(
    r"(?i)(?:sort|cache|primary|foreign|unique|partition|shard|lookup|bundle|i18n|msg|message|label|map|routing|group|hash|index|key)[._-]?key$"
)


def is_sensitive_key(key: str, value: str = "") -> bool:
    """Return True if parameter/property key appears to hold credential/secret material."""
    if not key:
        return False
    cleaned = key.strip().strip("\"'")
    if len(cleaned) < 3:
        return False
    if _BENIGN_KEY_EXCLUSION_RE.search(cleaned):
        return False
    if _SENSITIVE_KEY_PATTERN.search(cleaned):
        return True
    # Also catch generic '*.key' when holding a 32-char hex string (likely key/ciphertext)
    if cleaned.lower().endswith("key") and not _NON_SECRET_KEY_ENDINGS_RE.search(cleaned):
        is_h32, _, _ = analyze_hex32(value)
        if is_h32:
            return True
    return False


def is_placeholder_value(value: str) -> bool:
    """Return True if value is empty, env-var substitution, or obvious template placeholder."""
    if value is None:
        return True
    v = value.strip().strip("\"'").strip()
    if not v:
        return True
    if _PLACEHOLDER_VALUE_RE.match(v):
        return True
    # Check Maven/Spring env placeholders like ${foo:default}
    if v.startswith("${") and v.endswith("}"):
        return True
    if v.startswith("#{") and v.endswith("}"):
        return True
    # Inline comment-only
    if v.startswith("#") and " " in v:
        return True
    return False


def strip_inline_comment(value: str) -> str:
    v = value.strip()
    if not v:
        return ""
    if v[0] in ("'", '"') and len(v) >= 2:
        quote = v[0]
        end = v.find(quote, 1)
        if end != -1:
            return v[1:end]
    # Remove trailing unquoted # comment for yaml/properties
    for marker in (" #", "\t#"):
        idx = v.find(marker)
        if idx != -1:
            v = v[:idx].strip()
    return v.strip().strip("\"'")


def classify_secret_value(
    value: str,
    is_client_side: bool,
    location_type: str,
    policy: Policy,
) -> Tuple[str, str, str, str, Optional[str]]:
    """Classify a populated sensitive value.

    Returns (rule_id, severity, status, reason, fingerprint).
    """
    cleaned = value.strip().strip("\"'")
    fp = short_fingerprint(cleaned)
    is_third_party_jar = location_type == "jar_third_party"

    # Client-side secrets are ALWAYS forbidden, even if encrypted-looking (YSP Sec. 7.5)
    if is_client_side:
        return (
            "SEC-CLIENT-SECRET",
            "CRITICAL",
            "FAIL",
            "Sensitive credential/API key embedded in client-side file (browser-accessible). Even encrypted-looking values are prohibited in client-side code.",
            fp,
        )

    # Check ENC(...)/VAULT(...)/JASYPT(...) wrapper
    enc_match = _ENC_WRAPPER_RE.match(cleaned)
    if enc_match:
        if is_third_party_jar and not policy.fail_on_third_party_jar_secrets:
            return (
                "JAR-SEC-WRAPPED",
                "LOW",
                "NEEDS_REVIEW",
                "Wrapped/encrypted-looking credential value found inside a third-party JAR (cannot modify directly). Verify whether vendor default/non-sensitive.",
                fp,
            )
        return (
            "SEC-ENC-DELIVERY",
            "HIGH",
            "NEEDS_REVIEW",
            "Encrypted-looking wrapped value (e.g., ENC(...)) present in package. Per YSP Ch. 8, confirm value was provisioned by IT/KMU and NOT supplied by Delivery Team.",
            fp,
        )

    # Check 32-character hexadecimal value (YSP Sec. 7.3)
    is_hex32, printable_count, is_hex_plaintext = analyze_hex32(cleaned)
    if is_hex32:
        if is_third_party_jar and not policy.fail_on_third_party_jar_secrets:
            return (
                "JAR-SEC-HEX32",
                "MEDIUM",
                "NEEDS_REVIEW",
                f"32-char hex credential-like value found inside third-party JAR (printable={printable_count}/16). Third-party JAR cannot be edited directly; review with Delivery/AMS.",
                fp,
            )
        if is_hex_plaintext:
            return (
                "SEC-HEX32-PLAINTEXT",
                "CRITICAL",
                "FAIL",
                f"32-char hex value decodes to {printable_count}/16 printable ASCII bytes — likely hex-encoded CLEAR-TEXT password, NOT encryption (YSP Sec. 7.3)!",
                fp,
            )
        return (
            "SEC-HEX32-VERIFY",
            "HIGH",
            "NEEDS_REVIEW",
            f"32-char hex value present (printable={printable_count}/16). Format alone does not prove encryption. Verify approved mechanism and confirm provisioned by IT/KMU, NOT Delivery Team (YSP Ch. 7 & 8).",
            fp,
        )

    # Clear-text credential value
    if is_third_party_jar and not policy.fail_on_third_party_jar_secrets:
        return (
            "JAR-SEC-CLEARTEXT",
            "MEDIUM",
            "NEEDS_REVIEW",
            "Possible hard-coded credential inside a third-party JAR property/config file (cannot modify directly). Verify whether it is a benign default/example/test value or escalate to vendor/CISO.",
            fp,
        )

    return (
        "SEC-CLEARTEXT",
        "CRITICAL",
        "FAIL",
        "Possible clear-text sensitive credential/secret detected in configuration or code. Must be removed from Delivery package and provisioned via IT/KMU.",
        fp,
    )


def scan_text_content(
    rel_path: str,
    text: str,
    ext: str,
    location_type: str,
    editable: bool,
    policy: Policy,
    container_path: Optional[str] = None,
) -> List[Dict]:
    """Run all content-level security checks on a decoded text file.

    Returns list of raw finding dicts (converted to Finding dataclasses by scanner).
    """
    hits: List[Dict] = []
    lines = text.splitlines()
    is_third_party_jar = location_type == "jar_third_party"
    is_public = location_type == "public"
    is_client_side = is_public and ext in (".js", ".mjs", ".cjs", ".html", ".htm", ".jsp", ".jspx", ".css")
    is_config_like = ext in (".properties", ".yml", ".yaml", ".xml", ".conf", ".cfg", ".ini", ".env", ".json")
    is_script_like = ext in (".sh", ".bat", ".cmd", ".ps1", ".sql")

    # Track (line_no, param) already flagged so we don't duplicate
    flagged_lines = set()

    # 1. Private Key PEM block detection (anywhere!)
    if _PRIVATE_KEY_HEADER_RE.search(text):
        line_no = 1
        for i, ln in enumerate(lines, 1):
            if _PRIVATE_KEY_HEADER_RE.search(ln):
                line_no = i
                break
        if is_third_party_jar and not policy.fail_on_third_party_jar_private_key:
            hits.append(
                dict(
                    rule_id="JAR-KEY-PEM",
                    category="third_party_jar",
                    severity="HIGH",
                    status="NEEDS_REVIEW",
                    title="Private key material header found in third-party JAR",
                    description="A PEM private key header was detected inside a third-party JAR (cannot modify directly). Verify whether it is a vendor test fixture or real production key; escalate immediately if real.",
                    line_number=line_no,
                    redacted_evidence="[REDACTED PRIVATE KEY HEADER PRESENT]",
                    remediation="Confirm with vendor/Delivery if this is a test-only key bundled in the library. If real or unused, replace library or request CISO exception.",
                    ysp_reference="YSP Ch. 9 (Private Keys)",
                    compliance=COMPLIANCE_MAP["keys"],
                    checklist_items=[11, 12, 18],
                    tags=["private-key", "third-party-jar"],
                )
            )
        else:
            hits.append(
                dict(
                    rule_id="KEY-PEM-PRIVATE",
                    category="keys",
                    severity="CRITICAL",
                    status="FAIL",
                    title="Private key material detected in file",
                    description="An unapproved PEM-encoded private key block was found. Private keys must only be stored in .p12 or .jceks keystores outside webapps and provisioned by IT/KMU.",
                    line_number=line_no,
                    redacted_evidence="[REDACTED PRIVATE KEY HEADER PRESENT]",
                    remediation="Stop deployment immediately. Remove private key from package, notify CISO (Nelby Joseph), and have IT/KMU rotate/re-provision in .p12/.jceks format.",
                    ysp_reference="YSP Ch. 9, Sec. 9.2–9.4",
                    compliance=COMPLIANCE_MAP["keys"],
                    checklist_items=[11, 12, 18, 19],
                    tags=["private-key", "ciso-escalate"],
                )
            )

    # 2. SVG active content check (YSP Sec. 5.5 note)
    if ext == ".svg" and _SVG_ACTIVE_RE.search(text):
        line_no = 1
        for i, ln in enumerate(lines, 1):
            if _SVG_ACTIVE_RE.search(ln):
                line_no = i
                break
        hits.append(
            dict(
                rule_id="CLIENT-SVG-ACTIVE",
                category="client_side",
                severity="HIGH",
                status="FAIL",
                title="Active script/event handler detected inside SVG image",
                description="SVG files can execute embedded JavaScript in browsers (XSS risk). Per YSP Sec. 5.5, SVGs must be purely static non-scriptable assets.",
                line_number=line_no,
                redacted_evidence="SVG contains <script>, javascript:, <foreignObject>, or inline event handler",
                remediation="Sanitize the SVG to remove active scripts/event handlers or replace with a raster image format (.png/.webp).",
                ysp_reference="YSP Sec. 5.5",
                compliance=COMPLIANCE_MAP["client_side"],
                checklist_items=[4, 5],
                tags=["svg", "xss"],
            )
        )

    # 3. Check for disguised CSV data renamed to .js (YSP Table 5-2)
    if is_public and ext == ".js" and len(lines) >= 3:
        non_empty = [l.strip() for l in lines[:10] if l.strip()]
        if len(non_empty) >= 3 and _JS_CSV_HEADER_RE.match(non_empty[0]):
            comma_counts = [l.count(",") for l in non_empty[:5]]
            if all(c == comma_counts[0] and c >= 3 for c in comma_counts) and not any(
                kw in non_empty[0] for kw in ("var ", "let ", "const ", "function", "//", "/*")
            ):
                hits.append(
                    dict(
                        rule_id="CLIENT-RENAMED-DATA",
                        category="client_side",
                        severity="HIGH",
                        status="NEEDS_REVIEW",
                        title="Public .js file looks like it might contain CSV data",
                        description="This .js file has rows separated by commas, which can happen if someone renamed a data file (like customer.csv) to .js — or if it is a generated JS list. Please open and check it.",
                        line_number=1,
                        redacted_evidence=f"CSV-like header row detected with {comma_counts[0] + 1} columns",
                        remediation="If it is customer/export data, remove it right away and report it. If it is valid JS code, record your confirmation.",
                        ysp_reference="YSP Sec. 5.3 & Table 5-2",
                        compliance=COMPLIANCE_MAP["client_side"],
                        checklist_items=[4, 23],
                        tags=["renamed-file", "possible-fp"],
                    )
                )

    # 4. Line-by-line inspection
    in_block_comment = False
    for line_no, raw_line in enumerate(lines, 1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        # Skip pure comment lines in properties/env/shell (keep HTML comments checked separately!)
        if ext in (".properties", ".env", ".conf", ".cfg", ".ini", ".sh") and stripped.startswith(("#", "!")):
            continue
        if ext in (".yml", ".yaml") and stripped.startswith("#"):
            continue
        if ext in (".js", ".mjs", ".cjs", ".css"):
            if stripped.startswith("//"):
                continue
            if "/*" in stripped and "*/" not in stripped:
                in_block_comment = True
                continue
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue

        # 4a. High-signal token patterns anywhere (AWS key, JWT, URL basic auth, JDBC embedded pass)
        for tok_id, tok_re, tok_desc in _TOKEN_PATTERNS:
            m = tok_re.search(raw_line)
            if not m:
                continue
            # Ignore localhost dummy/example URLs? Keep flagged so human verifies, except placeholders
            val = m.group(0)
            if tok_id == "URL_BASIC_AUTH" and is_placeholder_value(m.group(2)):
                continue
            if tok_id == "JDBC_EMBEDDED_PASS" and is_placeholder_value(m.group(1)):
                continue
            key_fp = short_fingerprint(val)
            status = "NEEDS_REVIEW" if (is_third_party_jar and not policy.fail_on_third_party_jar_secrets) else "FAIL"
            sev = "MEDIUM" if status == "NEEDS_REVIEW" else "CRITICAL"
            cat = "third_party_jar" if is_third_party_jar else "secrets"
            hits.append(
                dict(
                    rule_id=f"JAR-TOK-{tok_id}" if is_third_party_jar else f"SEC-TOK-{tok_id}",
                    category=cat,
                    severity=sev,
                    status=status,
                    title=tok_desc + (" (inside third-party JAR)" if is_third_party_jar else ""),
                    description=(
                        "Detected a high-confidence embedded credential/token pattern inside a third-party JAR (not directly editable). Review with vendor/AMS."
                        if is_third_party_jar
                        else "Detected a high-confidence embedded credential/token pattern. Secrets must never be committed or shipped inside deployment packages."
                    ),
                    line_number=line_no,
                    parameter_name=tok_id,
                    redacted_evidence=f"Pattern={tok_id}, {mask_value(val)}",
                    remediation=(
                        "Confirm whether this token is an inactive vendor example or real credential. If real, escalate to vendor/CISO."
                        if is_third_party_jar
                        else "Remove credential from package, notify CISO (Nelby Joseph), rotate compromised credential, and provision via IT/KMU."
                    ),
                    ysp_reference="YSP Ch. 7 & Ch. 8",
                    compliance=COMPLIANCE_MAP["third_party_jar" if is_third_party_jar else "secrets"],
                    fingerprint=key_fp,
                    checklist_items=[7, 8, 16, 18, 19],
                    tags=["token", "secret"] + (["third-party-jar"] if is_third_party_jar else ["ciso-escalate"]),
                )
            )
            flagged_lines.add(line_no)

        # 4b. Key-value credential detection
        candidates: List[Tuple[str, str, str]] = []
        if ext in (".properties", ".env", ".conf", ".cfg", ".ini"):
            m = _PROP_LINE_RE.match(raw_line)
            if m:
                candidates.append((m.group(1), strip_inline_comment(m.group(3)), m.group(2)))
        elif ext in (".yml", ".yaml"):
            m = _YAML_LINE_RE.match(raw_line)
            if m:
                val_raw = strip_inline_comment(m.group(3))
                if val_raw and not val_raw.startswith(("|", ">", "{", "[")):
                    candidates.append((m.group(2).strip("\"'"), val_raw, ": "))
        elif ext == ".json":
            for m in _JSON_KV_RE.finditer(raw_line):
                candidates.append((m.group(1), m.group(2), ": "))
        elif ext in (".xml", ".tld", ".jsp", ".jspx", ".html", ".htm"):
            for m in _XML_ATTR_RE.finditer(raw_line):
                candidates.append((m.group(1), m.group(3), "="))
            for m in _XML_TAG_RE.finditer(raw_line):
                candidates.append((m.group(1), m.group(2).strip(), ">"))
            if ext in (".jsp", ".jspx", ".html", ".htm"):
                for m in _JS_ASSIGN_RE.finditer(raw_line):
                    candidates.append((m.group(1), m.group(3), "="))
        elif ext in (".js", ".mjs", ".cjs") or is_script_like:
            for m in _JS_ASSIGN_RE.finditer(raw_line):
                candidates.append((m.group(1), m.group(3), "="))
            if is_script_like:
                m = _PROP_LINE_RE.match(raw_line)
                if m:
                    candidates.append((m.group(1), strip_inline_comment(m.group(3)), m.group(2)))

        for key, val, sep in candidates:
            if line_no in flagged_lines:
                continue
            if not is_sensitive_key(key, val):
                continue
            if is_placeholder_value(val):
                continue
            # Ignore obvious JS variable/property references or code expressions
            if is_client_side and re.match(r"^[a-zA-Z_$][a-zA-Z0-9_$.()]*$", val) and len(val) < 28:
                # e.g. password = userInput or password = form.pwd.value
                if "." in val or "(" in val or val.lower() in ("password", "secret", "token", "apikey", "undefined"):
                    continue
            # Ignore single-char punctuation or boolean/numbers like password: 0
            if len(val) < 3 or val.lower() in ("true", "false", "yes", "no", "null", "none"):
                continue

            rule_id, sev, status, reason, fp = classify_secret_value(
                val, is_client_side, location_type, policy
            )
            cat = (
                "third_party_jar"
                if is_third_party_jar
                else ("secrets" if not rule_id.startswith("SEC-HEX32") else "hex32")
            )
            is_context_xml = rel_path.lower().endswith("context.xml")
            checklist = [7, 8, 9, 16, 17, 18, 19]
            if is_context_xml:
                checklist.append(15)
            if rule_id.startswith("SEC-HEX32"):
                checklist.append(10)

            hits.append(
                dict(
                    rule_id=rule_id,
                    category=cat,
                    severity=sev,
                    status=status,
                    title=(
                        f"Sensitive parameter '{key}' populated"
                        + (" in client-side code" if is_client_side else "")
                        + (" (third-party JAR)" if is_third_party_jar else "")
                    ),
                    description=reason,
                    line_number=line_no,
                    parameter_name=key,
                    redacted_evidence=f"{key}{sep}{mask_value(val)}",
                    remediation=(
                        "Third-party JAR cannot be edited directly. Confirm with Delivery/vendor whether this value is a benign default/placeholder. Document decision or apply approved exception."
                        if is_third_party_jar
                        else (
                            "Remove all secrets from client-side files immediately; move sensitive calls server-side."
                            if is_client_side
                            else (
                                "Stop deployment. Verify with IT/KMU whether this 32-hex value was provisioned by IT/KMU using the approved encryption mechanism. If supplied by Delivery, reject package and inform Nelby Joseph."
                                if rule_id.startswith("SEC-HEX32") or rule_id == "SEC-ENC-DELIVERY"
                                else "Stop deployment. Delivery Team must supply a blank template only. Report to Nelby Joseph and have IT/KMU provision & rotate the production credential."
                            )
                        )
                    ),
                    ysp_reference="YSP Ch. 7, Ch. 8" + (" & Sec. 7.4" if is_context_xml else ""),
                    compliance=COMPLIANCE_MAP["third_party_jar" if is_third_party_jar else ("hex32" if "HEX32" in rule_id else "secrets")],
                    fingerprint=fp,
                    checklist_items=sorted(set(checklist)),
                    tags=(
                        ["third-party-jar", "cannot-edit"]
                        if is_third_party_jar
                        else (["secret", "ciso-escalate"] if status == "FAIL" else ["secret", "verify-it-kmu"])
                    ),
                )
            )
            flagged_lines.add(line_no)

        # 4c. Configuration red flags (skip XML namespace lines)
        if is_config_like and not _XMLNS_LINE_RE.search(raw_line):
            for rf_id, rf_re, rf_sev, rf_title, rf_rem in _CONFIG_RED_FLAGS:
                if rf_re.search(raw_line):
                    # Avoid flagging trustAll=false or ssl.verify=true
                    if rf_id == "CFG-TLS-BYPASS":
                        low = raw_line.lower()
                        if ("trustall" in low or "trust.all" in low) and "false" in low:
                            continue
                        if (
                            "ssl.verify" in low
                            or "verifyservercertificate" in low
                            or "rejectunauthorized" in low
                            or "checkserveridentity" in low
                        ) and "true" in low:
                            continue
                    status = "NEEDS_REVIEW"
                    if not is_third_party_jar and rf_id in ("CFG-HOSTNAME-ALLOW-ALL", "CFG-TLS-BYPASS", "CFG-TEST-DEMO"):
                        status = "FAIL"
                    cat = "third_party_jar" if is_third_party_jar else "config_redflags"
                    # Short safe snippet (redacted just in case)
                    snippet = stripped[:120] + ("..." if len(stripped) > 120 else "")
                    hits.append(
                        dict(
                            rule_id=f"JAR-{rf_id}" if is_third_party_jar else rf_id,
                            category=cat,
                            severity="LOW" if is_third_party_jar else rf_sev,
                            status=status,
                            title=rf_title + (" (third-party JAR)" if is_third_party_jar else ""),
                            description=(
                                f"Configuration red flag detected inside a third-party JAR (cannot modify directly). Verify whether active in production runtime."
                                if is_third_party_jar
                                else f"Production configuration red flag detected (YSP Table 6-1): {rf_title}."
                            ),
                            line_number=line_no,
                            redacted_evidence=snippet,
                            remediation=rf_rem,
                            ysp_reference="YSP Ch. 6, Table 6-1",
                            compliance=COMPLIANCE_MAP["third_party_jar" if is_third_party_jar else "config_redflags"],
                            checklist_items=[6],
                            tags=["config-redflag"] + (["third-party-jar"] if is_third_party_jar else []),
                        )
                    )

            # Session timeout check
            sm = _SESSION_TIMEOUT_RE.search(raw_line)
            if sm:
                raw_num = sm.group(1) or sm.group(2)
                unit = (sm.group(3) or "m").lower()
                if raw_num:
                    minutes = int(raw_num)
                    if unit == "s":
                        minutes = minutes // 60
                    elif unit == "h":
                        minutes = minutes * 60
                    if minutes > policy.max_session_timeout_minutes:
                        hits.append(
                            dict(
                                rule_id="JAR-CFG-SESSION-TIMEOUT" if is_third_party_jar else "CFG-SESSION-TIMEOUT",
                                category="third_party_jar" if is_third_party_jar else "config_redflags",
                                severity="LOW" if is_third_party_jar else "MEDIUM",
                                status="NEEDS_REVIEW",
                                title=f"Excessive session timeout ({minutes} minutes)",
                                description=f"Session timeout exceeds recommended threshold of {policy.max_session_timeout_minutes} minutes, extending hijack window.",
                                line_number=line_no,
                                redacted_evidence=stripped[:100],
                                remediation=f"Reduce session timeout to <= {policy.max_session_timeout_minutes} minutes or document approved business exception.",
                                ysp_reference="YSP Table 6-1",
                                compliance=COMPLIANCE_MAP["config_redflags"],
                                checklist_items=[6],
                                tags=["session-timeout"],
                            )
                        )

        # 4d. Runtime file storage locations pointing to public webapps (YSP Ch. 11)
        if is_config_like and _RUNTIME_PATH_KEY_RE.search(raw_line) and _PUBLIC_WEBAPP_PATH_RE.search(raw_line):
            hits.append(
                dict(
                    rule_id="RUN-PUBLIC-STORAGE",
                    category="runtime_paths",
                    severity="HIGH",
                    status="NEEDS_REVIEW" if is_third_party_jar else "FAIL",
                    title="Runtime file/log/upload path points inside public webapps directory",
                    description="Files written into public webapps folders at runtime (uploads, exports, PDFs, temp files, logs) may become downloadable over HTTP/HTTPS.",
                    line_number=line_no,
                    redacted_evidence=stripped[:140],
                    remediation="Relocate upload, export, report, temp, and log directories to secure storage outside webapps (e.g., /app/<app>/secure/).",
                    ysp_reference="YSP Ch. 10 & Ch. 11",
                    compliance=COMPLIANCE_MAP["runtime_paths"],
                    checklist_items=[20, 21],
                    tags=["runtime-path"],
                )
            )

        # 4e. Client-side hygiene checks (YSP Table 5-2)
        if is_client_side:
            if ext in (".js", ".mjs", ".cjs"):
                if _JS_DEBUG_FLAG_RE.search(raw_line):
                    hits.append(
                        dict(
                            rule_id="CLIENT-DEBUG-FLAG",
                            category="client_side",
                            severity="MEDIUM",
                            status="NEEDS_REVIEW",
                            title="Client-side DEBUG flag enabled",
                            description="DEBUG = true in JavaScript may expose verbose internal behavior or sensitive values in production browser consoles.",
                            line_number=line_no,
                            redacted_evidence=stripped[:120],
                            remediation="Set DEBUG = false or strip debug code in production builds.",
                            ysp_reference="YSP Table 5-2",
                            compliance=COMPLIANCE_MAP["client_side"],
                            checklist_items=[4],
                            tags=["client-side", "debug"],
                        )
                    )
                if _JS_CONSOLE_SECRET_RE.search(raw_line):
                    hits.append(
                        dict(
                            rule_id="CLIENT-CONSOLE-SENSITIVE",
                            category="client_side",
                            severity="MEDIUM",
                            status="NEEDS_REVIEW",
                            title="Browser console log mentions a sensitive word (please check)",
                            description="A console.log/debug/error line mentions a word like token, password, secret, or API key. Sometimes this is just a harmless error message (like 'Invalid password'), and sometimes it prints a real secret variable.",
                            line_number=line_no,
                            redacted_evidence=stripped[:120],
                            remediation="Check the line: if it prints a real variable/value, remove it before deploying. If it is just a plain message string, mark as reviewed.",
                            ysp_reference="YSP Table 5-2",
                            compliance=COMPLIANCE_MAP["client_side"],
                            checklist_items=[4, 8],
                            tags=["client-side", "logging", "possible-fp"],
                        )
                    )

            ip_match = _INTERNAL_IP_RE.search(raw_line)
            if ip_match:
                hits.append(
                    dict(
                        rule_id="CLIENT-INTERNAL-IP",
                        category="client_side",
                        severity="MEDIUM",
                        status="NEEDS_REVIEW",
                        title=f"Internal/private IP address ({ip_match.group(0)}) in client-side file",
                        description="Internal RFC1918 IP addresses in browser-accessible files disclose internal network topology and may reference non-production endpoints.",
                        line_number=line_no,
                        redacted_evidence=f"Internal IP reference: {ip_match.group(0)}",
                        remediation="Confirm whether endpoint is intentionally public; replace internal IPs with approved external domain names.",
                        ysp_reference="YSP Table 5-2",
                        compliance=COMPLIANCE_MAP["client_side"],
                        checklist_items=[4, 6],
                        tags=["client-side", "internal-endpoint"],
                    )
                )

    # 5. HTML comments in JSP / HTML (sent to browser! YSP Table 3-3 & 5-2)
    if is_client_side and ext in (".jsp", ".jspx", ".html", ".htm"):
        for cm in _HTML_COMMENT_RE.finditer(text):
            body = cm.group(1)
            if _SENSITIVE_COMMENT_KW_RE.search(body):
                line_no = text[: cm.start()].count("\n") + 1
                matched_kw = _SENSITIVE_COMMENT_KW_RE.search(body).group(0)
                hits.append(
                    dict(
                        rule_id="CLIENT-HTML-COMMENT",
                        category="client_side",
                        severity="MEDIUM",
                        status="NEEDS_REVIEW",
                        title=f"Potentially sensitive HTML comment in client-side page (keyword: '{matched_kw}')",
                        description="HTML comments (<!-- -->) in JSP/HTML are sent to every browser visitor (unlike JSP comments <%-- --%> which are stripped server-side).",
                        line_number=line_no,
                        redacted_evidence=f"HTML comment containing keyword '{matched_kw}' (body redacted for safety, len={len(body)})",
                        remediation="Remove the comment or convert sensitive JSP comments to server-side <%-- ... --%>.",
                        ysp_reference="YSP Table 3-3 & Table 5-2",
                        compliance=COMPLIANCE_MAP["client_side"],
                        checklist_items=[4, 7],
                        tags=["client-side", "html-comment"],
                    )
                )

    return hits


def check_key_file(
    rel_path: str,
    location_type: str,
) -> Optional[Dict]:
    """Check key/certificate/keystore file format and location (YSP Ch. 9)."""
    filename = PurePosixPath(rel_path.replace("\\", "/")).name
    fl = filename.lower()
    ext = get_effective_extension(filename)

    if fl in _PROHIBITED_KEY_FILENAMES or ext in _PROHIBITED_KEY_EXTS:
        return dict(
            rule_id="KEY-PROHIBITED-FORMAT",
            category="keys",
            severity="CRITICAL",
            status="FAIL",
            title=f"Prohibited private key format '{filename}'",
            description="Private keys in .key, .der, or OpenSSH formats are prohibited. Only .p12 (preferred) or .jceks keystores are permitted, stored outside webapps and provisioned by IT/KMU.",
            redacted_evidence=f"File: {filename} ({location_type})",
            remediation="Stop deployment. Remove file, inform Nelby Joseph, and obtain IT/KMU-provisioned .p12 or .jceks keystore in secure storage.",
            ysp_reference="YSP Ch. 9, Table 9-1",
            compliance=COMPLIANCE_MAP["keys"],
            checklist_items=[11, 12, 18],
            tags=["private-key", "ciso-escalate"],
        )

    if ext in _APPROVED_KEYSTORE_EXTS:
        if location_type == "public":
            return dict(
                rule_id="KEY-KEYSTORE-PUBLIC",
                category="keys",
                severity="CRITICAL",
                status="FAIL",
                title=f"Keystore file '{filename}' placed in PUBLIC folder",
                description="Keystores must never reside inside publicly accessible web folders. Move to secure storage outside webapps (e.g., /app/tomcat/<app>/secure/keystore/).",
                redacted_evidence=f"Keystore in public path: {rel_path}",
                remediation="Stop deployment immediately. Remove keystore from public folder and escalate to CISO & IT/KMU.",
                ysp_reference="YSP Ch. 9, Sec. 9.3",
                compliance=COMPLIANCE_MAP["keys"],
                checklist_items=[11, 12],
                tags=["keystore", "public-exposure", "ciso-escalate"],
            )
        return dict(
            rule_id="KEY-KEYSTORE-VERIFY",
            category="keys",
            severity="MEDIUM",
            status="NEEDS_REVIEW",
            title=f"Keystore '{filename}' requires IT/KMU custody & content verification",
            description="Approved keystore format detected. Its internal contents are password-protected (not scanned). Confirm provisioned by IT/KMU (NOT Delivery Team) and filesystem permissions are 600/640.",
            redacted_evidence=f"Approved keystore format ({ext}) at {rel_path}",
            remediation="Verify with keytool -list -v (prompted password), confirm IT/KMU provenance, and verify secure location outside webapps.",
            ysp_reference="YSP Ch. 9, Sec. 9.3–9.4",
            compliance=COMPLIANCE_MAP["keys"],
            checklist_items=[11, 12, 17, 18, 22],
            tags=["keystore", "verify-it-kmu"],
        )

    if ext in _LEGACY_KEYSTORE_EXTS:
        return dict(
            rule_id="KEY-JKS-LEGACY",
            category="keys",
            severity="HIGH" if location_type == "public" else "MEDIUM",
            status="FAIL" if location_type == "public" else "NEEDS_REVIEW",
            title=f"Legacy JKS keystore '{filename}' detected",
            description="YSP Table 9-1 approves .p12 (preferred) and .jceks (legacy approved only). Confirm exception or migrate to PKCS#12 (.p12).",
            redacted_evidence=f"JKS file at {rel_path}",
            remediation="Migrate to .p12 keystore provisioned by IT/KMU, or obtain documented exception from CISO.",
            ysp_reference="YSP Table 9-1",
            compliance=COMPLIANCE_MAP["keys"],
            checklist_items=[11, 12],
            tags=["keystore"],
        )

    if ext in _CERT_EXTS:
        if location_type == "public":
            return dict(
                rule_id="KEY-CERT-PUBLIC",
                category="keys",
                severity="HIGH",
                status="FAIL",
                title=f"Certificate/PEM file '{filename}' placed in PUBLIC folder",
                description="Certificate and PEM files are not allowed in public application folders.",
                redacted_evidence=f"File at {rel_path}",
                remediation="Move certificate to protected/secure storage outside webapps.",
                ysp_reference="YSP Ch. 5 & Ch. 9",
                compliance=COMPLIANCE_MAP["keys"],
                checklist_items=[4, 12],
                tags=["certificate", "public-exposure"],
            )
        return None  # Private key body check is performed by scan_text_content

    return None


def is_test_jsp_name(filename: str) -> bool:
    return bool(_TEST_JSP_RE.match(filename))
