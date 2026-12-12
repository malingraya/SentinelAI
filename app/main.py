"""FastAPI Security Gateway for SentinelAI.

Pipeline for every request:
1. Inspect & Detect: Check prompt for injection / malicious intent.
2. Authorize: Verify user role has permission for the requested tool (RBAC).
3. Execute: Run the simulated tool.
4. Redact: Mask sensitive data (emails, phones, SSNs, API keys, passwords).
5. Audit: Log the decision to SQLite.
"""

from pathlib import Path

from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.audit import DEFAULT_DB_PATH, get_logs, get_stats, init_db, log_event
from app.rbac import ROLE_PERMISSIONS, authorize_tool
from app.redaction import redact_sensitive_data
from app.security import inspect_prompt
from app.tools import TOOL_DESCRIPTIONS, execute_tool

app = FastAPI(
    title="SentinelAI Security Gateway",
    description="Lightweight Agentic AI Security Gateway with Prompt Inspection, RBAC, Redaction, and Audit Logging.",
    version="1.0.0",
)


class GatewayRequest(BaseModel):
    user_role: str = Field(..., examples=["analyst"], description="admin, analyst, or guest")
    prompt: str = Field(..., examples=["Show me this month's sales summary."])
    requested_tool: str = Field(default="none", examples=["read_sales_report"])


class GatewayResponse(BaseModel):
    decision: str
    reason: str
    user_role: str
    requested_tool: str
    risk_score: int
    matched_rules: list[str]
    tool_output: str | None = None
    redactions_applied: list[str]
    timestamp: str


def process_gateway_request(
    user_role: str,
    prompt: str,
    requested_tool: str = "none",
    db_path: Path = DEFAULT_DB_PATH,
) -> GatewayResponse:
    """Run the 5-step SentinelAI security pipeline and record an audit log."""
    role = (user_role or "").strip().lower()
    tool = (requested_tool or "none").strip().lower()

    # Step 1: Prompt Injection & Intent Detection
    sec = inspect_prompt(prompt)
    if not sec.is_safe:
        ts = log_event(
            user_role=role,
            prompt=prompt,
            requested_tool=tool,
            decision="BLOCKED",
            risk_score=sec.risk_score,
            reason=sec.reason,
            redactions_applied=[],
            db_path=db_path,
        )
        return GatewayResponse(
            decision="BLOCKED",
            reason=sec.reason,
            user_role=role,
            requested_tool=tool,
            risk_score=sec.risk_score,
            matched_rules=sec.matched_rules,
            tool_output=None,
            redactions_applied=[],
            timestamp=ts,
        )

    # Step 2: Role-Based Access Control (RBAC)
    allowed, rbac_reason = authorize_tool(role, tool)
    if not allowed:
        ts = log_event(
            user_role=role,
            prompt=prompt,
            requested_tool=tool,
            decision="BLOCKED",
            risk_score=sec.risk_score,
            reason=rbac_reason,
            redactions_applied=[],
            db_path=db_path,
        )
        return GatewayResponse(
            decision="BLOCKED",
            reason=rbac_reason,
            user_role=role,
            requested_tool=tool,
            risk_score=sec.risk_score,
            matched_rules=[],
            tool_output=None,
            redactions_applied=[],
            timestamp=ts,
        )

    # Step 3: Execute Simulated Tool
    raw_output = execute_tool(tool, prompt)

    # Step 4: Sensitive Data Redaction
    safe_output, redactions = redact_sensitive_data(raw_output)

    # Step 5: Audit Logging
    ts = log_event(
        user_role=role,
        prompt=prompt,
        requested_tool=tool,
        decision="ALLOWED",
        risk_score=sec.risk_score,
        reason=rbac_reason,
        redactions_applied=redactions,
        db_path=db_path,
    )

    return GatewayResponse(
        decision="ALLOWED",
        reason=rbac_reason,
        user_role=role,
        requested_tool=tool,
        risk_score=sec.risk_score,
        matched_rules=[],
        tool_output=safe_output,
        redactions_applied=redactions,
        timestamp=ts,
    )


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/")
def health_check() -> dict:
    return {
        "service": "SentinelAI Security Gateway",
        "status": "running",
        "pipeline": ["Inspect", "Detect", "Authorize", "Redact", "Audit"],
    }


@app.get("/tools")
def list_tools() -> dict:
    return {
        "tools": TOOL_DESCRIPTIONS,
        "role_permissions": {role: sorted(tools) for role, tools in ROLE_PERMISSIONS.items()},
    }


@app.post("/gateway/inspect", response_model=GatewayResponse)
def inspect_request(payload: GatewayRequest) -> GatewayResponse:
    return process_gateway_request(
        user_role=payload.user_role,
        prompt=payload.prompt,
        requested_tool=payload.requested_tool,
    )


@app.get("/audit/logs")
def read_audit_logs(limit: int = 100) -> dict:
    return {"logs": get_logs(limit=limit)}


@app.get("/audit/stats")
def read_audit_stats() -> dict:
    return get_stats()
