"""Admin-only security policy management routes."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from agentshield.policy_engine import DEFAULT_POLICY_PATH

from .deps import (
    AppServices,
    AuthenticatedRequestContext,
    get_services,
    require_admin,
)

router = APIRouter(prefix="/api/policies", tags=["policies"])


class PolicyToggleRequest(BaseModel):
    enabled: bool


def _load_policy_document(path: Path = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {"settings": {}, "rules": []}
    return data


def _save_policy_document(doc: dict[str, Any], path: Path = DEFAULT_POLICY_PATH) -> None:
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


@router.get("")
def list_policies(
    auth: AuthenticatedRequestContext = Depends(require_admin),
    services: AppServices = Depends(get_services),
) -> dict:
    """List AgentShield security policy rules (Admin only)."""
    doc = _load_policy_document()
    rules = list(doc.get("rules") or [])
    return {
        "settings": doc.get("settings") or {},
        "rules": [
            {
                "id": r.get("id"),
                "name": r.get("name"),
                "description": r.get("description", ""),
                "priority": r.get("priority"),
                "action": r.get("action"),
                "enabled": bool(r.get("enabled", True)),
                "reason": r.get("reason", ""),
            }
            for r in sorted(rules, key=lambda item: int(item.get("priority", 999)))
        ],
    }


@router.patch("/{rule_id}")
def toggle_policy_rule(
    rule_id: str,
    body: PolicyToggleRequest,
    auth: AuthenticatedRequestContext = Depends(require_admin),
    services: AppServices = Depends(get_services),
) -> dict:
    """Enable or disable a security policy rule (Admin only, audited in SQLite)."""
    doc = _load_policy_document()
    rules = list(doc.get("rules") or [])
    target = None
    for rule in rules:
        if str(rule.get("id")) == rule_id:
            target = rule
            break

    if target is None:
        raise HTTPException(status_code=404, detail=f"Policy rule '{rule_id}' not found.")

    old_enabled = bool(target.get("enabled", True))
    target["enabled"] = bool(body.enabled)
    _save_policy_document(doc)

    services.audit_logger.log_authz_event(
        event_type="authorization.policy_updated",
        action="toggle_policy_rule",
        reason=(
            f"Admin '{auth.user_context.user_id}' set rule '{rule_id}' "
            f"enabled={bool(body.enabled)} (was {old_enabled})."
        ),
        allowed=True,
        user_id=auth.user_context.user_id,
        clerk_session_id=auth.identity.session_id,
        request_id=auth.request_id,
        details={
            "rule_id": rule_id,
            "old_enabled": old_enabled,
            "new_enabled": bool(body.enabled),
        },
    )
    return {
        "rule": {
            "id": target.get("id"),
            "name": target.get("name"),
            "enabled": bool(target.get("enabled", True)),
            "action": target.get("action"),
            "priority": target.get("priority"),
        }
    }

