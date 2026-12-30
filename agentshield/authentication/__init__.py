"""Clerk authentication and centralized RBAC package for AgentShield."""

from .clerk_auth import (
    AuthenticatedIdentity,
    ClerkAuthenticationError,
    ClerkAuthenticator,
    DEFAULT_ROLE,
    VALID_ROLES,
    extract_bearer_token,
    extract_trusted_role,
    serialize_clerk_user,
)
from .role_manager import ClerkAuthAdapter, RoleManager, RolePermissionError

__all__ = [
    "AuthenticatedIdentity",
    "ClerkAuthAdapter",
    "ClerkAuthenticationError",
    "ClerkAuthenticator",
    "DEFAULT_ROLE",
    "RoleManager",
    "RolePermissionError",
    "VALID_ROLES",
    "extract_bearer_token",
    "extract_trusted_role",
    "serialize_clerk_user",
]
