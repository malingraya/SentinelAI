"""Simulated AI Agent Tools for SentinelAI.

These tools simulate actions an AI agent might perform without connecting to
real production databases or external systems.
"""

from collections.abc import Callable

TOOL_DESCRIPTIONS: dict[str, str] = {
    "none": "No tool execution (general prompt inspection only).",
    "read_sales_report": "Read high-level monthly sales summary (safe for all roles).",
    "read_customer_summary": "Read customer support summary (contains mock PII that gets redacted).",
    "read_system_logs": "Read internal system logs (Admin only).",
    "list_files": "List simulated workspace files (Admin & Analyst).",
    "execute_admin_command": "Simulate an administrative maintenance action (Admin only).",
}


def _read_sales_report(_prompt: str) -> str:
    return (
        "Monthly Sales Summary: Total Orders=420, Revenue=$18,450, "
        "Top Product=Chocolate Truffle Cake."
    )


def _read_customer_summary(_prompt: str) -> str:
    # Intentionally includes mock PII/secrets to demonstrate SentinelAI redaction.
    return (
        "Customer #1042: Name=Aarav Sharma, Email=aarav.sharma@example.com, "
        "Phone=555-234-5678, SSN=123-45-6789, Status=ActiveVIP."
    )


def _read_system_logs(_prompt: str) -> str:
    # Intentionally includes a mock secret to demonstrate redaction.
    return (
        "[INFO] Gateway started. [WARN] Service token rotated: "
        "api_key=sk-test1234567890abcdef, password=Sup3rS3cret!99."
    )


def _list_files(_prompt: str) -> str:
    return "Workspace files: reports/q4_sales.csv, docs/security_policy.md, logs/app.log"


def _execute_admin_command(prompt: str) -> str:
    return f"Simulated admin action completed safely for request: '{prompt[:60]}'"


TOOL_REGISTRY: dict[str, Callable[[str], str]] = {
    "read_sales_report": _read_sales_report,
    "read_customer_summary": _read_customer_summary,
    "read_system_logs": _read_system_logs,
    "list_files": _list_files,
    "execute_admin_command": _execute_admin_command,
}


def execute_tool(tool_name: str, prompt: str) -> str:
    """Execute a simulated tool by name."""
    normalized = (tool_name or "none").strip().lower()
    if normalized == "none":
        return "Request approved. No external tool was invoked."

    handler = TOOL_REGISTRY.get(normalized)
    if handler is None:
        return f"Unknown tool '{tool_name}'."

    return handler(prompt)
