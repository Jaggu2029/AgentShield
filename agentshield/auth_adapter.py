"""Modular authorization adapter for AgentShield.

Person 3 is responsible for the real Authorization layer.
Until Person 3's implementation is ready, MockAuthAdapter supplies simple
Employee, Manager, and Admin roles with deterministic permissions.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class UserContext:
    """Identity and permissions of the user running the agent."""

    user_id: str
    role: str
    department: str = "General"
    email: str = "user@example.com"
    permissions: set[str] = field(default_factory=set)
    denied_files: set[str] = field(default_factory=set)
    can_send_external: bool = False
    can_access_confidential: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "role": self.role,
            "department": self.department,
            "email": self.email,
            "permissions": sorted(self.permissions),
            "denied_files": sorted(self.denied_files),
            "can_send_external": self.can_send_external,
            "can_access_confidential": self.can_access_confidential,
        }


@dataclass
class AuthDecision:
    """Result returned by an authorization check."""

    authorized: bool
    reason: str
    user_id: str
    role: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "authorized": self.authorized,
            "reason": self.reason,
            "user_id": self.user_id,
            "role": self.role,
        }


class AuthAdapter(ABC):
    """Interface that Person 3's authorization module can implement directly."""

    @abstractmethod
    def get_user(self, user_id: str) -> UserContext | None:
        """Look up a user by ID."""

    @abstractmethod
    def authorize_tool(
        self, user: UserContext, tool_name: str, args: dict[str, Any]
    ) -> AuthDecision:
        """Return whether `user` is allowed to invoke `tool_name` with `args`."""


class MockAuthAdapter(AuthAdapter):
    """Mock RBAC provider with Employee, Manager, and Admin roles for testing."""

    ROLE_TEMPLATES: dict[str, dict[str, Any]] = {
        "Employee": {
            "permissions": {
                "read_file",
                "read_email",
                "read_webpage",
                "search_database",
                "send_email",
            },
            "denied_files": {"secret.txt", "salary.txt", "payroll.csv", "bank.txt"},
            "can_send_external": False,
            "can_access_confidential": False,
        },
        "Manager": {
            "permissions": {
                "read_file",
                "read_email",
                "read_webpage",
                "search_database",
                "send_email",
                "export_report",
            },
            "denied_files": set(),
            "can_send_external": True,
            "can_access_confidential": True,
        },
        "Admin": {
            "permissions": {
                "read_file",
                "read_email",
                "read_webpage",
                "search_database",
                "send_email",
                "export_report",
                "export_database",
                "delete_file",
                "modify_policy",
            },
            "denied_files": set(),
            "can_send_external": True,
            "can_access_confidential": True,
        },
    }

    def __init__(self) -> None:
        self._users: dict[str, UserContext] = {
            "emp_1": self._build_user("emp_1", "Employee", "Engineering", "emp1@example.com"),
            "mgr_1": self._build_user("mgr_1", "Manager", "Operations", "mgr1@example.com"),
            "adm_1": self._build_user("adm_1", "Admin", "Security", "admin@example.com"),
        }

    def _build_user(
        self, user_id: str, role: str, department: str, email: str
    ) -> UserContext:
        template = self.ROLE_TEMPLATES[role]
        return UserContext(
            user_id=user_id,
            role=role,
            department=department,
            email=email,
            permissions=set(template["permissions"]),
            denied_files=set(template["denied_files"]),
            can_send_external=bool(template["can_send_external"]),
            can_access_confidential=bool(template["can_access_confidential"]),
        )

    def get_user(self, user_id: str) -> UserContext | None:
        return self._users.get(user_id)

    def get_user_by_role(self, role: str) -> UserContext:
        """Convenience helper for tests and demos."""
        normalized = role.strip().capitalize()
        for user in self._users.values():
            if user.role == normalized:
                return user
        if normalized in self.ROLE_TEMPLATES:
            return self._build_user(
                f"mock_{normalized.lower()}",
                normalized,
                "General",
                f"{normalized.lower()}@example.com",
            )
        raise ValueError(f"Unknown mock role: {role!r}. Expected Employee, Manager, or Admin.")

    def authorize_tool(
        self, user: UserContext, tool_name: str, args: dict[str, Any]
    ) -> AuthDecision:
        """Check whether the user's role permits this tool and target resource."""
        if not tool_name or not isinstance(tool_name, str):
            return AuthDecision(
                authorized=False,
                reason="Invalid or missing tool name.",
                user_id=user.user_id,
                role=user.role,
            )

        if tool_name not in user.permissions:
            return AuthDecision(
                authorized=False,
                reason=f"Role '{user.role}' does not have permission to call '{tool_name}'.",
                user_id=user.user_id,
                role=user.role,
            )

        if tool_name == "read_file":
            file_name = str(args.get("name", "")).strip().lower()
            if file_name in {f.lower() for f in user.denied_files}:
                return AuthDecision(
                    authorized=False,
                    reason=f"Role '{user.role}' is not authorized to read restricted file '{file_name}'.",
                    user_id=user.user_id,
                    role=user.role,
                )

        return AuthDecision(
            authorized=True,
            reason=f"Role '{user.role}' is authorized to call '{tool_name}'.",
            user_id=user.user_id,
            role=user.role,
        )

