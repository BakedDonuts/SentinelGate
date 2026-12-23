"""Step 3: PII & Secret detection and redaction (Regex + Luhn + Shannon Entropy)."""

import math
import re
from collections import Counter
from typing import Any, Literal

from app.models import ThreatFinding

# Protocol/metadata keys we should never scan or modify when walking JSON payloads
_SKIP_KEYS = {"id", "object", "model", "role", "finish_reason", "created", "type"}

# --- Compiled regex patterns (compiled once at import time for <1ms latency) ---

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_KNOWN_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], Literal["high", "critical"]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "critical"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "critical"),
    ("stripe_live_key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "critical"),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "high",
    ),
]

# Context-aware generic secret assignment: e.g. api_key="Ab9$kL..." or token: <high-entropy>
_GENERIC_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?token|password)"
    r"(\s*[:=]\s*['\"]?)([A-Za-z0-9_\-+/=.]{20,})(['\"]?)"
)

# Candidate credit card numbers (13-19 digits, optionally separated by spaces or dashes)
_CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

# US SSN (excludes invalid area codes 000, 666, 900-999 and 00/0000 groups)
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")

# Standard email address
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character: H = -sum(p * log2(p)).

    Real cryptographic tokens/API keys typically score >= 3.5-4.5 bits/char,
    whereas placeholders like 'YOUR_API_KEY_HERE' or repeated chars score lower.
    """
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def passes_luhn(number: str) -> bool:
    """Validate a candidate credit card number with the standard Luhn (mod-10) checksum.

    Eliminates false positives on random 16-digit tracking/order IDs.
    """
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial all-same-digit sequences like 0000000000000000
    if len(set(digits)) == 1:
        return False

    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _looks_like_placeholder(token: str) -> bool:
    """Heuristic guard to ignore obvious non-secret placeholders."""
    lower = token.lower()
    placeholder_markers = ("your_", "example", "placeholder", "changeme", "dummy", "redacted")
    return any(marker in lower for marker in placeholder_markers)


def scan_and_redact_text(
    text: str,
    layer: Literal["pii", "output_guard"] = "pii",
) -> tuple[str, list[ThreatFinding]]:
    """Scan a string for secrets and PII, returning (redacted_text, findings)."""
    if not text:
        return text, []

    redacted = text
    findings: list[ThreatFinding] = []

    # 1. PEM Private Keys
    if _PRIVATE_KEY_RE.search(redacted):
        redacted, count = _PRIVATE_KEY_RE.subn("[REDACTED_PRIVATE_KEY]", redacted)
        findings.append(
            ThreatFinding(
                layer=layer,
                rule_id="private_key",
                severity="critical",
                score=1.0,
                detail=f"Detected {count} PEM private key block(s).",
            )
        )

    # 2. Known provider secrets & JWTs
    for rule_id, pattern, severity in _KNOWN_SECRET_PATTERNS:
        redacted, count = pattern.subn("[REDACTED_SECRET]", redacted)
        if count > 0:
            findings.append(
                ThreatFinding(
                    layer=layer,
                    rule_id=rule_id,
                    severity=severity,
                    score=1.0,
                    detail=f"Detected {count} {rule_id.replace('_', ' ')} credential(s).",
                )
            )

    # 3. Context + Shannon entropy generic secret detection
    generic_hits = 0

    def _replace_high_entropy_secret(match: re.Match[str]) -> str:
        nonlocal generic_hits
        key_name, sep, secret_val, quote = match.groups()
        if _looks_like_placeholder(secret_val):
            return match.group(0)
        entropy = shannon_entropy(secret_val)
        if entropy >= 3.5:
            generic_hits += 1
            return f"{key_name}{sep}[REDACTED_SECRET]{quote}"
        return match.group(0)

    redacted = _GENERIC_SECRET_RE.sub(_replace_high_entropy_secret, redacted)
    if generic_hits > 0:
        findings.append(
            ThreatFinding(
                layer=layer,
                rule_id="high_entropy_secret",
                severity="high",
                score=0.9,
                detail=f"Detected {generic_hits} high-entropy secret value(s).",
            )
        )

    # 4. Credit cards (verified with Luhn checksum to minimize false positives)
    cc_hits = 0

    def _replace_valid_cc(match: re.Match[str]) -> str:
        nonlocal cc_hits
        candidate = match.group(0)
        if passes_luhn(candidate):
            cc_hits += 1
            return "[REDACTED_CC]"
        return candidate

    redacted = _CC_CANDIDATE_RE.sub(_replace_valid_cc, redacted)
    if cc_hits > 0:
        findings.append(
            ThreatFinding(
                layer=layer,
                rule_id="credit_card",
                severity="high",
                score=1.0,
                detail=f"Detected {cc_hits} Luhn-verified credit card number(s).",
            )
        )

    # 5. US Social Security Numbers
    redacted, ssn_count = _SSN_RE.subn("[REDACTED_SSN]", redacted)
    if ssn_count > 0:
        findings.append(
            ThreatFinding(
                layer=layer,
                rule_id="ssn",
                severity="high",
                score=1.0,
                detail=f"Detected {ssn_count} SSN pattern(s).",
            )
        )

    # 6. Email addresses
    redacted, email_count = _EMAIL_RE.subn("[REDACTED_EMAIL]", redacted)
    if email_count > 0:
        findings.append(
            ThreatFinding(
                layer=layer,
                rule_id="email",
                severity="medium",
                score=0.85,
                detail=f"Detected {email_count} email address(es).",
            )
        )

    return redacted, findings


def scan_and_redact_payload(
    payload: Any,
    layer: Literal["pii", "output_guard"] = "pii",
) -> tuple[Any, list[ThreatFinding]]:
    """Recursively scan & redact string fields in a JSON payload without mutating input."""
    findings: list[ThreatFinding] = []

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            cleaned, node_findings = scan_and_redact_text(node, layer=layer)
            findings.extend(node_findings)
            return cleaned
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            result: dict[str, Any] = {}
            for key, value in node.items():
                if key in _SKIP_KEYS:
                    result[key] = value
                else:
                    result[key] = _walk(value)
            return result
        return node

    sanitized = _walk(payload)
    return sanitized, findings
