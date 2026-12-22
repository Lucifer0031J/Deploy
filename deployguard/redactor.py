"""Safe redaction utilities.

YSP Guideline Ch. 7.3 & Ch. 13: NEVER record raw passwords, tokens, API keys,
32-hex credential values, or private key material in reports, logs, or evidence.
"""

import hashlib
import re
from typing import Tuple


_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")

_SECRET_KV_RE = re.compile(
    r"""(?i)((?:pass(?:word|wd)?|pwd|secret|api[._-]?key|api[._-]?secret|"""
    r"""auth[._-]?token|access[._-]?key|secret[._-]?key|client[._-]?secret|"""
    r"""private[._-]?key|storepass|keypass|keystore[._-]?password|"""
    r"""truststore[._-]?password|jwt[._-]?secret|hmac[._-]?secret|"""
    r"""encryption[._-]?key|signing[._-]?key|bearer|token)["']?\s*[:=]\s*["']?)([^"'\s,;<>]+)"""
)


def short_fingerprint(value: str) -> str:
    """Return a short non-reversible SHA-256 prefix for reuse correlation only."""
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    return digest[:10]


def analyze_hex32(value: str) -> Tuple[bool, int, bool]:
    """Analyze a potential 32-character hex value per YSP Section 7.3.

    Returns (is_hex32, printable_ascii_byte_count, likely_hex_encoded_plaintext).
    """
    cleaned = value.strip()
    if not _HEX32_RE.match(cleaned):
        return (False, 0, False)
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return (False, 0, False)
    printable = sum(1 for b in raw if 32 <= b <= 126)
    # 14 or more printable ASCII chars out of 16 bytes strongly indicates hex-encoded plaintext
    return (True, printable, printable >= 14)


def mask_value(value: str, include_fingerprint: bool = True) -> str:
    """Return a strictly redacted description of a sensitive value."""
    if value is None:
        return "<empty>"
    cleaned = value.strip()
    if not cleaned:
        return "<empty>"
    length = len(cleaned)
    meta = [f"len={length}"]

    is_hex32, printable, is_encoded_plain = analyze_hex32(cleaned)
    if is_hex32:
        meta.append("hex32")
        meta.append(f"printable={printable}/16")
        if is_encoded_plain:
            meta.append("LIKELY_HEX_PLAINTEXT")
    elif _HEX_RE.match(cleaned):
        meta.append(f"hex{length}")

    if include_fingerprint:
        meta.append(f"fp={short_fingerprint(cleaned)}")

    return f"****[REDACTED: {', '.join(meta)}]"


def redact_assignment(key: str, value: str, separator: str = "=", line_prefix: str = "") -> str:
    """Format a redacted key/value assignment without exposing the secret."""
    masked = mask_value(value)
    return f"{line_prefix}{key}{separator}{masked}"


def redact_line(line: str, max_len: int = 180) -> str:
    """Best-effort redaction of any secret values occurring on a line (e.g., diffs)."""
    if "PRIVATE KEY" in line.upper():
        return "[REDACTED PRIVATE KEY MATERIAL]"

    def _repl(match: re.Match) -> str:
        prefix = match.group(1)
        val = match.group(2)
        if not val or val.startswith("${") or val.startswith("#{"):
            return match.group(0)
        return prefix + mask_value(val, include_fingerprint=False)

    redacted = _SECRET_KV_RE.sub(_repl, line)
    # Also redact URL basic auth user:pass@host
    redacted = re.sub(
        r"(https?|ftp|jdbc:[a-z0-9:]+://)([^/\s:@]+):([^/\s@]+)@",
        r"\1\2:****[REDACTED]@",
        redacted,
        flags=re.IGNORECASE,
    )
    # Redact JWT-like tokens
    redacted = re.sub(
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}",
        "****[REDACTED_JWT]",
        redacted,
    )
    # Redact AWS Access Keys
    redacted = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "****[REDACTED_AWS_KEY]", redacted)
    # Redact standalone 32-hex inside quotes in diffs
    redacted = re.sub(
        r'(["\'])[0-9a-fA-F]{32}(["\'])',
        r"\1****[REDACTED_HEX32]\2",
        redacted,
    )
    if len(redacted) > max_len:
        return redacted[:max_len] + "...[truncated]"
    return redacted
