"""Shared FastAPI dependencies for Clerk authentication, RBAC, and audit logging.

Clerk is the single source of truth for user identity, profile data, and roles
(`publicMetadata.role`). SQLite stores audit logs and encrypted Gmail OAuth credentials.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Request

from agentshield.audit import AuditLogger
from agentshield.authentication import (
    AuthenticatedIdentity,
    ClerkAuthAdapter,
    ClerkAuthenticationError,
    ClerkAuthenticator,
    RoleManager,
)
from agentshield.auth_adapter import UserContext
from agentshield.screening import HybridInputScreener, InputScreener
from database.database import Database


@dataclass
class AppServices:
    """Container holding shared backend services (easy to inject mocks in tests)."""

    db: Database
    authenticator: ClerkAuthenticator
    role_manager: RoleManager
    auth_adapter: ClerkAuthAdapter
    audit_logger: AuditLogger
    screener: HybridInputScreener | InputScreener
    ai_client: Any = None


@dataclass
class AuthenticatedRequestContext:
    """Trusted user context attached to an authenticated FastAPI request."""

    identity: AuthenticatedIdentity
    clerk_user: dict[str, Any]
    user_context: UserContext
    request_id: str


def get_services(request: Request) -> AppServices:
    services = getattr(request.app.state, "services", None)
    if services is None:
        raise HTTPException(status_code=500, detail="Backend services are not initialized.")
    return services


def require_authenticated_user(
    request: Request,
    services: AppServices = Depends(get_services),
) -> AuthenticatedRequestContext:
    """Verify Clerk session token and load authoritative role from Clerk `publicMetadata`."""
    request_id = f"req_{uuid.uuid4().hex[:12]}"

    try:
        identity = services.authenticator.authenticate_request(request)
    except ClerkAuthenticationError as exc:
        event_type = (
            "authentication.missing_token"
            if exc.code == "missing_token"
            else "authentication.invalid_token"
        )
        services.audit_logger.log_auth_event(
            event_type=event_type,
            action=f"{request.method} {request.url.path}",
            reason=exc.reason,
            request_id=request_id,
            execution_status="denied",
            details={"error_code": exc.code, "path": request.url.path},
        )
        status_code = 500 if exc.code == "server_not_configured" else 401
        raise HTTPException(status_code=status_code, detail=exc.reason) from exc

    # Fetch authoritative profile/role from Clerk Backend API; assign default Employee
    # in Clerk publicMetadata if no valid role exists yet.
    try:
        clerk_user, role_initialized = services.role_manager.ensure_verified_user(
            identity.clerk_user_id
        )
    except ClerkAuthenticationError as exc:
        services.audit_logger.log_auth_event(
            event_type="authorization.role_lookup_failed",
            action=f"{request.method} {request.url.path}",
            reason=exc.reason,
            user_id=identity.clerk_user_id,
            clerk_session_id=identity.session_id,
            request_id=request_id,
            execution_status="denied",
            details={"error_code": exc.code},
        )
        raise HTTPException(status_code=401, detail=exc.reason) from exc
    except Exception as exc:
        services.audit_logger.log_auth_event(
            event_type="authorization.role_lookup_failed",
            action=f"{request.method} {request.url.path}",
            reason=f"Clerk user/role lookup failed: {type(exc).__name__}",
            user_id=identity.clerk_user_id,
            clerk_session_id=identity.session_id,
            request_id=request_id,
            execution_status="error",
        )
        raise HTTPException(
            status_code=500,
            detail="Failed to retrieve trusted user role from Clerk.",
        ) from exc

    if role_initialized:
        services.audit_logger.log_auth_event(
            event_type="authentication.user_role_initialized",
            action="clerk_ensure_user_role",
            reason=(
                "Assigned initial role "
                f"'{clerk_user['role']}' in Clerk publicMetadata."
            ),
            user_id=identity.clerk_user_id,
            clerk_session_id=identity.session_id,
            request_id=request_id,
            execution_status="completed",
            details={"assigned_role": clerk_user["role"], "source": "clerk_public_metadata"},
        )

    services.audit_logger.log_auth_event(
        event_type="authentication.request_verified",
        action=f"{request.method} {request.url.path}",
        reason="Verified Clerk session token accepted.",
        user_id=identity.clerk_user_id,
        clerk_session_id=identity.session_id,
        request_id=request_id,
        execution_status="completed",
        details={"role": clerk_user["role"], "source": "clerk_public_metadata"},
    )

    if clerk_user.get("account_status", "active") != "active":
        services.audit_logger.log_authz_event(
            event_type="authorization.permission_denied",
            action=f"{request.method} {request.url.path}",
            reason=f"Clerk account status is '{clerk_user.get('account_status')}'.",
            allowed=False,
            user_id=identity.clerk_user_id,
            clerk_session_id=identity.session_id,
            request_id=request_id,
        )
        raise HTTPException(status_code=403, detail="Account is not active.")

    user_context = services.role_manager.build_user_context(clerk_user)
    return AuthenticatedRequestContext(
        identity=identity,
        clerk_user=clerk_user,
        user_context=user_context,
        request_id=request_id,
    )


def require_manager_or_admin(
    request: Request,
    auth: AuthenticatedRequestContext = Depends(require_authenticated_user),
    services: AppServices = Depends(get_services),
) -> AuthenticatedRequestContext:
    """Restrict an endpoint to Manager and Admin users (blocks Employee with 403)."""
    if not services.role_manager.can_view_team_audit_logs(auth.user_context):
        services.audit_logger.log_authz_event(
            event_type="authorization.permission_denied",
            action=f"{request.method} {request.url.path}",
            reason=f"Role '{auth.user_context.role}' lacks Manager or Admin privileges.",
            allowed=False,
            user_id=auth.user_context.user_id,
            clerk_session_id=auth.identity.session_id,
            request_id=auth.request_id,
            details={"role": auth.user_context.role},
        )
        raise HTTPException(
            status_code=403,
            detail="Manager or Admin privileges are required for this operation.",
        )
    return auth


def require_admin(
    request: Request,
    auth: AuthenticatedRequestContext = Depends(require_authenticated_user),
    services: AppServices = Depends(get_services),
) -> AuthenticatedRequestContext:
    """Restrict an endpoint strictly to verified Admin users."""
    if not services.role_manager.has_app_permission(auth.user_context.role, "admin:access"):
        services.audit_logger.log_authz_event(
            event_type="authorization.unauthorized_admin_request",
            action=f"{request.method} {request.url.path}",
            reason=f"Role '{auth.user_context.role}' attempted an Admin-only operation.",
            allowed=False,
            user_id=auth.user_context.user_id,
            clerk_session_id=auth.identity.session_id,
            request_id=auth.request_id,
            details={"role": auth.user_context.role},
        )
        raise HTTPException(
            status_code=403,
            detail="Admin privileges are required for this operation.",
        )
    return auth
