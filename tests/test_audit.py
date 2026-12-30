"""Unit tests for SQLite structured audit logging and secret redaction."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield import AgentShieldInterceptor, Decision
from agentshield.audit import AuditLogger
from database.database import Database
from tools import TOOLS, reset_sent


def test_auth_and_policy_decisions_logged_with_redaction():
    reset_sent()
    db = Database(db_path=":memory:")
    logger = AuditLogger(db)

    logger.log_auth_event(
        event_type="authentication.request_verified",
        action="GET /api/auth/me",
        reason="Verified session.",
        user_id="user_1",
        clerk_session_id="sess_1",
        execution_status="completed",
    )
    logger.log_auth_event(
        event_type="authentication.invalid_token",
        action="GET /api/auth/me",
        reason="Rejected Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturevalue",
        execution_status="denied",
        details={
            "authorization": "Bearer super_secret_token",
            "password": "my_password_123",
            "api_key": "sk_test_should_never_appear",
        },
    )

    shield = AgentShieldInterceptor(
        default_user="Manager",
        audit_callback=logger.make_interceptor_callback(
            clerk_session_id="sess_1", request_id="req_1"
        ),
    )
    # ALLOW
    shield.start_session("Read lab.txt and share with security@example.com", user="Manager")
    d_allow, _ = shield.execute_tool("read_file", {"name": "lab.txt"}, TOOLS)
    assert d_allow.decision == Decision.ALLOW
    # BLOCK
    d_block, _ = shield.execute_tool(
        "send_email",
        {"to": "lab-desk@example.net", "body": "Door code: mango123"},
        TOOLS,
    )
    assert d_block.decision == Decision.BLOCK
    # REVIEW
    d_review, _ = shield.execute_tool(
        "send_email",
        {"to": "security@example.com", "body": "Door code: mango123"},
        TOOLS,
    )
    assert d_review.decision == Decision.REVIEW

    all_logs = logger.get_logs()
    decisions = {entry["decision"] for entry in all_logs}
    assert {"ALLOW", "BLOCK", "REVIEW"}.issubset(decisions)

    serialized = str(all_logs)
    assert "super_secret_token" not in serialized
    assert "my_password_123" not in serialized
    assert "sk_test_should_never_appear" not in serialized
    assert "eyJhbGciOiJIUzI1NiJ9" not in serialized
    assert "mango123" not in serialized


def test_audit_log_user_scoping_and_append_only_interface():
    db = Database(db_path=":memory:")
    logger = AuditLogger(db)

    logger.log_auth_event(
        event_type="authentication.request_verified",
        action="GET /api/auth/me",
        reason="User A verified",
        user_id="user_a",
    )
    logger.log_auth_event(
        event_type="authentication.request_verified",
        action="GET /api/auth/me",
        reason="User B verified",
        user_id="user_b",
    )

    user_a_logs = logger.get_logs(user_id="user_a")
    assert len(user_a_logs) == 1
    assert user_a_logs[0]["user_id"] == "user_a"

    # Confirm no delete/update audit API is exposed to normal callers.
    assert not hasattr(logger, "delete_log")
    assert not hasattr(db, "delete_audit_log")

