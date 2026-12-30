"""Protected audit log routes (Employee: own, Manager: own + team, Admin: all)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from .deps import (
    AppServices,
    AuthenticatedRequestContext,
    get_services,
    require_authenticated_user,
    require_manager_or_admin,
)

router = APIRouter(prefix="/api/audit-logs", tags=["audit-logs"])

# Admin-only security events hidden from Manager team views.
_ADMIN_ONLY_EVENTS = {
    "authorization.role_changed",
    "authorization.policy_updated",
    "authorization.unauthorized_admin_request",
}


@router.get("")
def get_audit_logs(
    decision: str | None = Query(default=None, description="Filter by ALLOW, BLOCK, or REVIEW"),
    event_type: str | None = Query(default=None, description="Filter by exact event type"),
    user_id: str | None = Query(default=None, description="Admin only: filter by Clerk user ID"),
    limit: int = Query(default=100, ge=1, le=500),
    auth: AuthenticatedRequestContext = Depends(require_authenticated_user),
    services: AppServices = Depends(get_services),
) -> dict:
    """Return audit records scoped to the caller's role permissions."""
    is_admin = services.role_manager.can_view_all_audit_logs(auth.user_context)

    if is_admin:
        scoped_user_id = user_id  # Admin may view all or filter by a specific user.
    else:
        if user_id and user_id != auth.user_context.user_id:
            services.audit_logger.log_authz_event(
                event_type="authorization.permission_denied",
                action="query_audit_logs",
                reason=(
                    f"Role '{auth.user_context.role}' attempted to read another user's audit logs."
                ),
                allowed=False,
                user_id=auth.user_context.user_id,
                clerk_session_id=auth.identity.session_id,
                request_id=auth.request_id,
                details={"requested_user_id": user_id},
            )
            raise HTTPException(
                status_code=403,
                detail="You are only permitted to view your own audit logs.",
            )
        scoped_user_id = auth.user_context.user_id

    logs = services.audit_logger.get_logs(
        user_id=scoped_user_id,
        decision=decision.strip() if decision else None,
        event_type=event_type.strip() if event_type else None,
        limit=limit,
    )
    return {
        "scope": "all" if is_admin else "own",
        "count": len(logs),
        "logs": logs,
    }


@router.get("/team")
def get_team_audit_logs(
    decision: str | None = Query(default=None, description="Filter by ALLOW, BLOCK, or REVIEW"),
    event_type: str | None = Query(default=None, description="Filter by exact event type"),
    limit: int = Query(default=100, ge=1, le=500),
    auth: AuthenticatedRequestContext = Depends(require_manager_or_admin),
    services: AppServices = Depends(get_services),
) -> dict:
    """Return authorized team audit logs (Manager and Admin only; 403 for Employee)."""
    is_admin = services.role_manager.can_view_all_audit_logs(auth.user_context)
    logs = services.audit_logger.get_logs(
        user_id=None,
        decision=decision.strip() if decision else None,
        event_type=event_type.strip() if event_type else None,
        limit=limit,
    )

    if not is_admin:
        # Managers see team operational/tool logs (excluding Admin-only role/policy events).
        logs = [
            entry
            for entry in logs
            if entry.get("event_type") not in _ADMIN_ONLY_EVENTS
            and entry.get("user_id") is not None
        ]

    services.audit_logger.log_authz_event(
        event_type="authorization.permission_granted",
        action="query_team_audit_logs",
        reason=f"Role '{auth.user_context.role}' accessed authorized team audit logs.",
        allowed=True,
        user_id=auth.user_context.user_id,
        clerk_session_id=auth.identity.session_id,
        request_id=auth.request_id,
        details={"scope": "all" if is_admin else "team", "count": len(logs)},
    )
    return {
        "scope": "all" if is_admin else "team",
        "count": len(logs),
        "logs": logs,
    }
