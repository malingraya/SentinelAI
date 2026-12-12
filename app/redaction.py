"""Sensitive Data Redaction (DLP) for SentinelAI responses."""

import re

# Ordered from most specific to more general to avoid partial/double matches.
REDACTION_PATTERNS: list[tuple[str, str, str]] = [
    (
        "API_KEY",
        r"\b(sk-[A-Za-z0-9]{12,}|api[_-]?key\s*[:=]\s*[^\s,;]+)",
        "[REDACTED_API_KEY]",
    ),
    (
        "PASSWORD",
        r"\b(password|passwd|pwd|secret)\s*[:=]\s*[^\s,;]+",
        "[REDACTED_SECRET]",
    ),
    (
        "SSN",
        r"\b\d{3}-\d{2}-\d{4}\b",
        "[REDACTED_SSN]",
    ),
    (
        "CREDIT_CARD",
        r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
        "[REDACTED_CARD]",
    ),
    (
        "EMAIL",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "[REDACTED_EMAIL]",
    ),
    (
        "PHONE",
        r"\b(?:\+?\d{1,3}[-\s]?)?\(?\d{3}\)?[-\s]?\d{3}[-\s]?\d{4}\b",
        "[REDACTED_PHONE]",
    ),
]


def redact_sensitive_data(text: str) -> tuple[str, list[str]]:
    """Redact sensitive information from `text` and return (redacted_text, applied_types)."""
    if not text:
        return text, []

    redacted = text
    applied: list[str] = []

    for label, pattern, replacement in REDACTION_PATTERNS:
        new_text, count = re.subn(pattern, replacement, redacted, flags=re.IGNORECASE)
        if count > 0:
            applied.append(label)
            redacted = new_text

    return redacted, applied
