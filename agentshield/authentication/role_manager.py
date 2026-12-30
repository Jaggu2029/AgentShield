"""Centralized Role-Based Access Control (RBAC) backed by Clerk `publicMetadata`.

Architecture decision:
- Clerk is the single source of truth for user identity, profile info, and roles.
- Roles are read from and written to Clerk's backend-controlled `publicMetadata`.
- SQLite is used ONLY for audit logs (never for users or roles).

Safe local CLI to list Clerk users and promote the first Admin account:
    python -m agentshield.authentication.role_manager list-users
    python -m agentshield.authentication.role_manager set-role <clerk_user_id> Admin
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from ..auth_adapter import AuthAdapter, AuthDecision, MockAuthAdapter, UserContext
from .clerk_auth import ClerkAuthenticator, VALID_ROLES


class RolePermissionError(PermissionError):
    """Raised when an authenticated user lacks permission for an operation."""


class RoleManager:
    """Single source of truth for application roles and RBAC checks (via Clerk)."""

    ROLE_TEMPLATES: dict[str, dict[str, Any]] = MockAuthAdapter.ROLE_TEMPLATES

    # Application-level permissions beyond individual agent tools.
    APP_PERMISSIONS: dict[str, set[str]] = {
        "Employee": {
            "agent:chat",
            "audit:read_own",
        },
        "Manager": {
            "agent:chat",
            "audit:read_own",
            "audit:read_team",
            "reports:export",
        },
        "Admin": {
            "agent:chat",
            "audit:read_own",
            "audit:read_team",
            "audit:read_all",
            "reports:export",
            "users:read_all",
            "users:manage_roles",
            "policies:manage",
            "admin:access",
        },
    }

    def __init__(self, clerk_auth: ClerkAuthenticator) -> None:
        self.clerk_auth = clerk_auth

    def is_valid_role(self, role: str) -> bool:
        return str(role or "").strip().capitalize() in VALID_ROLES

    def has_app_permission(self, role: str, permission: str) -> bool:
        normalized = str(role or "").strip().capitalize()
        return permission in self.APP_PERMISSIONS.get(normalized, set())

    def can_view_team_audit_logs(self, user: UserContext) -> bool:
        return self.has_app_permission(user.role, "audit:read_team")

    def can_view_all_audit_logs(self, user: UserContext) -> bool:
        return self.has_app_permission(user.role, "audit:read_all")

    def can_manage_roles(self, user: UserContext) -> bool:
        return self.has_app_permission(user.role, "users:manage_roles")

    def can_manage_policies(self, user: UserContext) -> bool:
        return self.has_app_permission(user.role, "policies:manage")

    def build_user_context(self, clerk_user: dict[str, Any]) -> UserContext:
        """Convert an authoritative Clerk user dict into an AgentShield `UserContext`.

        Missing or invalid role values always fail safely to `Employee`.
        """
        raw_role = clerk_user.get("role")
        role = str(raw_role).strip().capitalize() if isinstance(raw_role, str) else ""
        if role not in self.ROLE_TEMPLATES:
            role = "Employee"

        template = self.ROLE_TEMPLATES[role]
        return UserContext(
            user_id=str(clerk_user["clerk_user_id"]),
            role=role,
            department=str(clerk_user.get("department") or "General"),
            email=str(clerk_user.get("email") or ""),
            permissions=set(template["permissions"]),
            denied_files=set(template["denied_files"]),
            can_send_external=bool(template["can_send_external"]),
            can_access_confidential=bool(template["can_access_confidential"]),
            metadata={
                "name": clerk_user.get("name", ""),
                "account_status": clerk_user.get("account_status", "active"),
                "role_source": "clerk_public_metadata",
            },
        )

    def ensure_verified_user(
        self,
        clerk_user_id: str,
        *,
        initial_admin_clerk_user_id: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Fetch user from Clerk and assign default `Employee` role if unset."""
        return self.clerk_auth.ensure_user_role(
            clerk_user_id,
            initial_admin_clerk_user_id=initial_admin_clerk_user_id,
        )

    def get_user_context(self, clerk_user_id: str) -> UserContext | None:
        clerk_user = self.clerk_auth.get_user(clerk_user_id)
        if clerk_user is None:
            return None
        return self.build_user_context(clerk_user)

    def list_users(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.clerk_auth.list_users(limit=limit)

    def change_user_role(
        self,
        *,
        actor: UserContext,
        target_clerk_user_id: str,
        new_role: str,
    ) -> tuple[dict[str, Any], str]:
        """Update a user's role in Clerk `publicMetadata` after strict Admin check.

        Users can NEVER change their own role via the API (prevents self-promotion
        and accidental Admin lockout).
        """
        if not self.can_manage_roles(actor):
            raise RolePermissionError(
                f"Role '{actor.role}' is not authorized to change application roles."
            )

        if actor.user_id == target_clerk_user_id:
            raise RolePermissionError(
                "Users cannot change their own role. Ask another Admin or use the local CLI."
            )

        normalized_role = str(new_role or "").strip().capitalize()
        if not self.is_valid_role(normalized_role):
            raise ValueError(
                f"Invalid role {new_role!r}. Expected Employee, Manager, or Admin."
            )

        existing = self.clerk_auth.get_user(target_clerk_user_id)
        if existing is None:
            raise LookupError(f"Clerk user '{target_clerk_user_id}' not found.")

        old_role = existing.get("role") or "Unassigned"
        updated = self.clerk_auth.update_user_role(target_clerk_user_id, normalized_role)
        return updated, old_role


class ClerkAuthAdapter(AuthAdapter):
    """Production AuthAdapter backed by Clerk `publicMetadata` + RoleManager.

    Plugs directly into the existing `AgentShieldInterceptor(auth_adapter=...)`
    without modifying interceptor logic.
    """

    def __init__(
        self,
        clerk_auth: ClerkAuthenticator,
        role_manager: RoleManager | None = None,
    ) -> None:
        self.clerk_auth = clerk_auth
        self.role_manager = role_manager or RoleManager(clerk_auth)

    def get_user(self, user_id: str) -> UserContext | None:
        return self.role_manager.get_user_context(user_id)

    def authorize_tool(
        self, user: UserContext, tool_name: str, args: dict[str, Any]
    ) -> AuthDecision:
        """Authorize a tool call using the user's fresh Clerk `publicMetadata.role`."""
        if not tool_name or not isinstance(tool_name, str):
            return AuthDecision(
                authorized=False,
                reason="Invalid or missing tool name.",
                user_id=user.user_id,
                role=user.role,
            )

        # Always refresh permissions from Clerk so role changes take effect immediately.
        fresh_user = self.get_user(user.user_id) or user
        if fresh_user.metadata.get("account_status", "active") != "active":
            return AuthDecision(
                authorized=False,
                reason="User account is not active.",
                user_id=fresh_user.user_id,
                role=fresh_user.role,
            )

        if tool_name not in fresh_user.permissions:
            return AuthDecision(
                authorized=False,
                reason=f"Role '{fresh_user.role}' does not have permission to call '{tool_name}'.",
                user_id=fresh_user.user_id,
                role=fresh_user.role,
            )

        if tool_name == "read_file":
            file_name = str(args.get("name", "")).strip().lower()
            if file_name in {f.lower() for f in fresh_user.denied_files}:
                return AuthDecision(
                    authorized=False,
                    reason=(
                        f"Role '{fresh_user.role}' is not authorized to read "
                        f"restricted file '{file_name}'."
                    ),
                    user_id=fresh_user.user_id,
                    role=fresh_user.role,
                )

        return AuthDecision(
            authorized=True,
            reason=f"Role '{fresh_user.role}' is authorized to call '{tool_name}'.",
            user_id=fresh_user.user_id,
            role=fresh_user.role,
        )


def _cli_main(argv: list[str]) -> int:
    """Safe local CLI to inspect Clerk users and assign the first Admin role."""
    load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")

    if len(argv) < 2:
        print("Usage:")
        print("  python -m agentshield.authentication.role_manager list-users")
        print("  python -m agentshield.authentication.role_manager set-role <clerk_user_id> <Employee|Manager|Admin>")
        return 1

    clerk_auth = ClerkAuthenticator()
    command = argv[1]

    if command == "list-users":
        users = clerk_auth.list_users()
        if not users:
            print("No users found in Clerk.")
            return 0
        for u in users:
            role_label = u["role"] or "Unassigned"
            print(f"{u['clerk_user_id']} | {role_label} | {u['email']} | {u['name']}")
        return 0

    if command == "set-role" and len(argv) == 4:
        from database.database import Database

        clerk_user_id, new_role = argv[2], argv[3]
        updated = clerk_auth.update_user_role(clerk_user_id, new_role)

        # Record the administrative role change in SQLite audit_logs.
        db = Database()
        db.insert_audit_log(
            event_type="authorization.role_changed",
            action="cli_set_clerk_role",
            user_id=clerk_user_id,
            decision="ALLOW",
            reason=(
                f"Clerk publicMetadata.role updated to '{updated['role']}' "
                "via local administrative CLI."
            ),
            execution_status="completed",
            details={"new_role": updated["role"], "actor": "local_cli", "source": "clerk"},
        )
        print(f"Updated Clerk user {clerk_user_id} -> publicMetadata.role={updated['role']}")
        return 0

    print("Invalid command. Run without arguments for usage.")
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
