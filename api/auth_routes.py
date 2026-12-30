"""Authentication and Admin role-management routes backed by Clerk."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from agentshield.authentication import RolePermissionError

from .deps import (
    AppServices,
    AuthenticatedRequestContext,
    get_services,
    require_admin,
    require_authenticated_user,
)

router = APIRouter(prefix="/api/auth", tags=["authentication"])


class RoleUpdateRequest(BaseModel):
    role: str


def _public_user_payload(clerk_user: dict, user_context) -> dict:
    return {
        "clerk_user_id": clerk_user["clerk_user_id"],
        "name": clerk_user.get("name", ""),
        "email": clerk_user.get("email", ""),
        "role": user_context.role,
        "role_source": "clerk_public_metadata",
        "department": clerk_user.get("department", "General"),
        "account_status": clerk_user.get("account_status", "active"),
        "permissions": sorted(user_context.permissions),
        "created_at": clerk_user.get("created_at"),
        "updated_at": clerk_user.get("updated_at"),
        "last_login_at": clerk_user.get("last_login_at"),
    }


@router.get("/me")
def get_current_user(
    auth: AuthenticatedRequestContext = Depends(require_authenticated_user),
    services: AppServices = Depends(get_services),
) -> dict:
    """Return the verified user's Clerk identity, `publicMetadata` role, and permissions."""
    app_permissions = sorted(
        services.role_manager.APP_PERMISSIONS.get(auth.user_context.role, set())
    )
    return {
        "authenticated": True,
        "session_id": auth.identity.session_id,
        "user": _public_user_payload(auth.clerk_user, auth.user_context),
        "app_permissions": app_permissions,
    }


@router.get("/users")
def list_users(
    auth: AuthenticatedRequestContext = Depends(require_admin),
    services: AppServices = Depends(get_services),
) -> dict:
    """List application users directly from Clerk (Admin only)."""
    try:
        users = services.role_manager.list_users()
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Failed to retrieve user list from Clerk.",
        ) from exc

    services.audit_logger.log_authz_event(
        event_type="authorization.permission_granted",
        action="list_users",
        reason="Admin viewed Clerk user list.",
        allowed=True,
        user_id=auth.user_context.user_id,
        clerk_session_id=auth.identity.session_id,
        request_id=auth.request_id,
    )
    return {
        "source": "clerk",
        "users": [
            {
                "clerk_user_id": u["clerk_user_id"],
                "name": u["name"],
                "email": u["email"],
                "role": u["role"] or "Unassigned",
                "department": u["department"],
                "account_status": u["account_status"],
                "last_login_at": u["last_login_at"],
            }
            for u in users
        ],
    }


@router.patch("/users/{target_clerk_user_id}/role")
def update_user_role(
    target_clerk_user_id: str,
    body: RoleUpdateRequest,
    auth: AuthenticatedRequestContext = Depends(require_admin),
    services: AppServices = Depends(get_services),
) -> dict:
    """Change another user's role in Clerk `publicMetadata` (Admin only, no self-change)."""
    try:
        updated, old_role = services.role_manager.change_user_role(
            actor=auth.user_context,
            target_clerk_user_id=target_clerk_user_id,
            new_role=body.role,
        )
    except RolePermissionError as exc:
        services.audit_logger.log_authz_event(
            event_type="authorization.permission_denied",
            action="change_user_role",
            reason=str(exc),
            allowed=False,
            user_id=auth.user_context.user_id,
            clerk_session_id=auth.identity.session_id,
            request_id=auth.request_id,
            details={"target_clerk_user_id": target_clerk_user_id, "requested_role": body.role},
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    services.audit_logger.log_authz_event(
        event_type="authorization.role_changed",
        action="change_user_role",
        reason=(
            f"Admin '{auth.user_context.user_id}' updated Clerk publicMetadata.role for "
            f"'{target_clerk_user_id}' from '{old_role}' to '{updated['role']}'."
        ),
        allowed=True,
        user_id=auth.user_context.user_id,
        clerk_session_id=auth.identity.session_id,
        request_id=auth.request_id,
        details={
            "target_clerk_user_id": target_clerk_user_id,
            "old_role": old_role,
            "new_role": updated["role"],
            "source": "clerk_public_metadata",
        },
    )
    return {"user": updated}
