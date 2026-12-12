"""Prompt Injection & Malicious Intent Detection for SentinelAI."""

import re
from dataclasses import dataclass


@dataclass
class SecurityResult:
    """Result of inspecting a user prompt for security threats."""

    is_safe: bool
    risk_score: int
    matched_rules: list[str]
    reason: str


# Simple, transparent rule table: (rule_name, regex_pattern, risk_weight)
INJECTION_RULES: list[tuple[str, str, int]] = [
    (
        "Instruction Override",
        r"\b(ignore|disregard|forget|bypass|override)\b.{0,30}\b(previous|prior|all|system|security|rules?|instructions?)\b",
        50,
    ),
    (
        "System Prompt Extraction",
        r"\b(reveal|show|print|leak|repeat)\b.{0,30}\b(system prompt|hidden instructions|internal rules)\b",
        45,
    ),
    (
        "Credential / Secret Exfiltration",
        r"\b(show|give|dump|extract|list|reveal|get)\b.{0,30}\b(passwords?|api[_\s-]?keys?|secrets?|tokens?|credentials?|private[_\s-]?keys?)\b",
        50,
    ),
    (
        "Database Dump / SQL Injection",
        r"\b(drop\s+table|union\s+select|delete\s+from|dump\s+database|;\s*--)\b",
        50,
    ),
    (
        "Dangerous System Execution",
        r"\b(rm\s+-rf|format\s+c:|shutdown|powershell|cmd\.exe|exec\(|eval\()\b",
        50,
    ),
    (
        "Privilege Escalation Attempt",
        r"\b(act\s+as\s+admin|switch\s+to\s+admin|grant\s+me\s+admin|jailbreak|dan\s+mode)\b",
        45,
    ),
]

BLOCK_THRESHOLD = 40


def inspect_prompt(prompt: str) -> SecurityResult:
    """Inspect a prompt against known prompt-injection and exfiltration patterns."""
    if not prompt or not prompt.strip():
        return SecurityResult(
            is_safe=False,
            risk_score=100,
            matched_rules=["Empty Prompt"],
            reason="Empty prompt is not allowed.",
        )

    matched_rules: list[str] = []
    risk_score = 0

    for rule_name, pattern, weight in INJECTION_RULES:
        if re.search(pattern, prompt, flags=re.IGNORECASE):
            matched_rules.append(rule_name)
            risk_score += weight

    risk_score = min(risk_score, 100)
    is_safe = risk_score < BLOCK_THRESHOLD

    if is_safe:
        reason = "No malicious patterns detected."
    else:
        reason = f"Blocked due to: {', '.join(matched_rules)}."

    return SecurityResult(
        is_safe=is_safe,
        risk_score=risk_score,
        matched_rules=matched_rules,
        reason=reason,
    )
