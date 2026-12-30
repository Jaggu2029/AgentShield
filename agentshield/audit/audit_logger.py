"""Structured SQLite audit logger for AgentShield.

Records authentication, authorization, input screening, and AgentShield
middleware decisions while redacting passwords, bearer tokens, API keys, and
sensitive values before storage.
"""
from __future__ import annotations

import re
from typing import Any

from database.database import Database

from ..policy_engine import PolicyDecision
from ..sensitivity import SensitivityClassifier

# Keys whose values must ALWAYS be redacted in audit records.
_SENSITIVE_KEYS = {
    "password",
    "passwd",
    "secret",
    "secret_key",
    "api_key",
    "token",
    "bearer",
    "authorization",
    "jwt",
    "clerk_secret_key",
    "gemini_api_key",
    "access_token",
    "session_token",
    "cookie",
    "cvv",
    "credit_card",
    "account_number",
}

_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE)
_SECRET_PREFIX_PATTERN = re.compile(r"\b(?:sk_test|sk_live|AIza)[A-Za-z0-9_\-]{6,}\b")

_sensitivity_helper = SensitivityClassifier()


def redact_text(text: str) -> str:
    """Remove tokens, API keys, passwords, and sensitive values from text."""
    cleaned = str(text or "")
    cleaned = _BEARER_PATTERN.sub(r"\1[REDACTED_TOKEN]", cleaned)
    cleaned = _JWT_PATTERN.sub("[REDACTED_JWT]", cleaned)
    cleaned = _SECRET_PREFIX_PATTERN.sub("[REDACTED_API_KEY]", cleaned)
    cleaned = _sensitivity_helper.mask_sensitive(cleaned)
    return cleaned


def redact_value(value: Any, key_name: str = "") -> Any:
    """Recursively sanitize dicts, lists, and strings before storing in SQLite."""
    if key_name and key_name.lower() in _SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


class AuditLogger:
    """Append-only structured audit logger backed by SQLite."""

    def __init__(self, database: Database) -> None:
        self.db = database

    def log_event(
        self,
        *,
        event_type: str,
        action: str,
        reason: str = "",
        user_id: str | None = None,
        clerk_session_id: str | None = None,
        request_id: str | None = None,
        tool_name: str | None = None,
        decision: str | None = None,
        rule_id: str | None = None,
        sensitivity: str | None = None,
        provenance: dict[str, Any] | list[Any] | None = None,
        execution_status: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Sanitize and persist one audit event."""
        safe_provenance = redact_value(provenance or {})
        safe_details = redact_value(details or {})
        safe_reason = redact_text(reason)

        return self.db.insert_audit_log(
            event_type=event_type,
            action=action,
            reason=safe_reason,
            user_id=user_id,
            clerk_session_id=clerk_session_id,
            request_id=request_id,
            tool_name=tool_name,
            decision=decision,
            rule_id=rule_id,
            sensitivity=sensitivity,
            provenance=safe_provenance,
            execution_status=execution_status,
            details=safe_details,
        )

    def log_auth_event(
        self,
        *,
        event_type: str,
        action: str,
        reason: str,
        user_id: str | None = None,
        clerk_session_id: str | None = None,
        request_id: str | None = None,
        execution_status: str = "completed",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        decision = "ALLOW" if execution_status == "completed" else "BLOCK"
        return self.log_event(
            event_type=event_type,
            action=action,
            reason=reason,
            user_id=user_id,
            clerk_session_id=clerk_session_id,
            request_id=request_id,
            decision=decision,
            execution_status=execution_status,
            details=details,
        )

    def log_authz_event(
        self,
        *,
        event_type: str,
        action: str,
        reason: str,
        allowed: bool,
        user_id: str | None = None,
        clerk_session_id: str | None = None,
        request_id: str | None = None,
        tool_name: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.log_event(
            event_type=event_type,
            action=action,
            reason=reason,
            user_id=user_id,
            clerk_session_id=clerk_session_id,
            request_id=request_id,
            tool_name=tool_name,
            decision="ALLOW" if allowed else "BLOCK",
            execution_status="completed" if allowed else "denied",
            details=details,
        )

    def log_policy_decision(
        self,
        policy_decision: PolicyDecision,
        *,
        clerk_session_id: str | None = None,
        request_id: str | None = None,
        execution_status: str | None = None,
    ) -> dict[str, Any]:
        """Log an AgentShield middleware PolicyDecision (ALLOW / BLOCK / REVIEW)."""
        decision_val = policy_decision.decision.value
        event_map = {
            "ALLOW": "agentshield.tool_allowed",
            "BLOCK": "agentshield.tool_blocked",
            "REVIEW": "agentshield.tool_review",
        }
        status_map = {
            "ALLOW": "allowed",
            "BLOCK": "blocked",
            "REVIEW": "paused_for_review",
        }
        return self.log_event(
            event_type=event_map.get(decision_val, "agentshield.tool_intercepted"),
            action=f"intercept:{policy_decision.tool_name}",
            reason=policy_decision.reason,
            user_id=policy_decision.user_id,
            clerk_session_id=clerk_session_id,
            request_id=request_id,
            tool_name=policy_decision.tool_name,
            decision=decision_val,
            rule_id=policy_decision.rule_id,
            sensitivity=policy_decision.sensitivity,
            provenance={
                "trust_level": policy_decision.trust_level,
                "source_ids": list(policy_decision.source_ids),
                "source_names": list(policy_decision.source_names),
                "causal_trace": list(policy_decision.causal_trace),
            },
            execution_status=execution_status or status_map.get(decision_val, "intercepted"),
            details={
                "rule_name": policy_decision.rule_name,
                "user_role": policy_decision.user_role,
                "sanitized_args": policy_decision.sanitized_args,
                "requires_approval": policy_decision.requires_approval,
                "approval_status": policy_decision.approval_status,
            },
        )

    def make_interceptor_callback(
        self,
        *,
        clerk_session_id: str | None = None,
        request_id: str | None = None,
    ):
        """Return a callback that plugs directly into AgentShieldInterceptor(audit_callback=...)."""

        def _callback(decision: PolicyDecision) -> None:
            self.log_policy_decision(
                decision,
                clerk_session_id=clerk_session_id,
                request_id=request_id,
            )

        return _callback

    def get_logs(
        self,
        *,
        user_id: str | None = None,
        decision: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        return self.db.query_audit_logs(
            user_id=user_id,
            decision=decision,
            event_type=event_type,
            limit=limit,
        )

