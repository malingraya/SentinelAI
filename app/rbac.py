"""Role-Based Access Control (RBAC) and Tool Authorization for SentinelAI."""

# Each role maps to the set of simulated tools it is allowed to invoke.
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "none",
        "read_sales_report",
        "read_customer_summary",
        "read_system_logs",
        "list_files",
        "execute_admin_command",
    },
    "analyst": {
        "none",
        "read_sales_report",
        "read_customer_summary",
        "list_files",
    },
    "guest": {
        "none",
        "read_sales_report",
    },
}

VALID_ROLES = tuple(ROLE_PERMISSIONS.keys())


def authorize_tool(role: str, tool_name: str) -> tuple[bool, str]:
    """Check whether `role` is authorized to execute `tool_name`."""
    normalized_role = (role or "").strip().lower()
    normalized_tool = (tool_name or "none").strip().lower()

    if normalized_role not in ROLE_PERMISSIONS:
        return False, f"Unknown role '{role}'. Valid roles: {', '.join(VALID_ROLES)}."

    allowed_tools = ROLE_PERMISSIONS[normalized_role]
    if normalized_tool not in allowed_tools:
        return (
            False,
            f"Role '{normalized_role}' is not authorized to use tool '{normalized_tool}'.",
        )

    return True, f"Role '{normalized_role}' is authorized for '{normalized_tool}'."
