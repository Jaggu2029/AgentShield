"""Clerk session verification and authoritative user/role API helpers.

Architecture decision:
- Clerk is the single source of truth for user identity, profile data, and roles.
- Roles (Employee, Manager, Admin) are stored strictly in Clerk's
  backend-controlled `publicMetadata.role`.
- `unsafeMetadata` and frontend-supplied roles/IDs are NEVER trusted.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from clerk_backend_api import Clerk
from clerk_backend_api.security.types import AuthenticateRequestOptions

VALID_ROLES = {"Employee", "Manager", "Admin"}
DEFAULT_ROLE = "Employee"


class ClerkAuthenticationError(Exception):
    """Raised when a request fails Clerk session token verification."""

    def __init__(self, reason: str, code: str = "unauthorized") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code


@dataclass(frozen=True)
class AuthenticatedIdentity:
    """Verified identity extracted solely from a validated Clerk session token."""

    clerk_user_id: str
    session_id: str | None = None
    email: str = ""
    name: str = ""
    claims: dict[str, Any] = field(default_factory=dict)


def _parse_authorized_parties(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]


def _format_clerk_timestamp(value: Any) -> str | None:
    """Convert Clerk epoch millisecond timestamps (or ISO strings) to UTC ISO strings."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc).isoformat()
    return str(value)


def extract_bearer_token(authorization_header: str | None) -> str:
    """Extract and validate the Authorization: Bearer <token> format."""
    if not authorization_header or not str(authorization_header).strip():
        raise ClerkAuthenticationError("Missing Authorization header.", code="missing_token")

    parts = str(authorization_header).strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise ClerkAuthenticationError(
            "Invalid Authorization header format. Expected 'Bearer <session_token>'.",
            code="invalid_header",
        )

    token = parts[1].strip()
    if not token:
        raise ClerkAuthenticationError("Empty bearer token.", code="missing_token")
    return token


def _extract_profile_from_claims(payload: dict[str, Any]) -> tuple[str, str]:
    """Read standard profile claims (email/name) if included in the JWT template."""
    email = str(payload.get("email") or payload.get("primary_email_address") or "").strip()
    name = str(payload.get("name") or payload.get("full_name") or "").strip()
    if not name:
        first = str(payload.get("first_name") or "").strip()
        last = str(payload.get("last_name") or "").strip()
        name = f"{first} {last}".strip()
    return name, email


def extract_trusted_role(public_metadata: dict[str, Any] | None) -> str | None:
    """Read a valid application role strictly from Clerk `publicMetadata`."""
    if not isinstance(public_metadata, dict):
        return None
    raw_role = public_metadata.get("role")
    if not isinstance(raw_role, str):
        return None
    normalized = raw_role.strip().capitalize()
    return normalized if normalized in VALID_ROLES else None


def serialize_clerk_user(user: Any) -> dict[str, Any]:
    """Normalize a Clerk `User` object into a safe dictionary.

    Reads role EXCLUSIVELY from `public_metadata` — never from `unsafe_metadata`.
    """
    clerk_user_id = str(getattr(user, "id", "") or "").strip()
    first = str(getattr(user, "first_name", "") or "").strip()
    last = str(getattr(user, "last_name", "") or "").strip()
    full_name = f"{first} {last}".strip()

    email = ""
    email_addresses = getattr(user, "email_addresses", None) or []
    primary_id = getattr(user, "primary_email_address_id", None)
    for item in email_addresses:
        if primary_id and getattr(item, "id", None) == primary_id:
            email = str(getattr(item, "email_address", "") or "").strip()
            break
    if not email and email_addresses:
        email = str(getattr(email_addresses[0], "email_address", "") or "").strip()

    public_meta = getattr(user, "public_metadata", None)
    if not isinstance(public_meta, dict):
        public_meta = {}
    role = extract_trusted_role(public_meta)
    department = str(public_meta.get("department") or "General").strip() or "General"

    banned = bool(getattr(user, "banned", False))
    locked = bool(getattr(user, "locked", False))
    account_status = "banned" if banned else ("locked" if locked else "active")

    return {
        "clerk_user_id": clerk_user_id,
        "name": full_name,
        "email": email,
        "role": role,  # None if not assigned in publicMetadata yet
        "department": department,
        "account_status": account_status,
        "created_at": _format_clerk_timestamp(getattr(user, "created_at", None)),
        "updated_at": _format_clerk_timestamp(getattr(user, "updated_at", None)),
        "last_login_at": _format_clerk_timestamp(getattr(user, "last_sign_in_at", None)),
    }


class ClerkAuthenticator:
    """Verifies Clerk session tokens and manages user profiles/roles via Clerk Backend API."""

    def __init__(
        self,
        *,
        secret_key: str | None = None,
        jwt_key: str | None = None,
        authorized_parties: list[str] | None = None,
        sdk_client: Any = None,
    ) -> None:
        self.secret_key = (
            secret_key if secret_key is not None else os.getenv("CLERK_SECRET_KEY", "").strip()
        )
        self.jwt_key = (
            jwt_key if jwt_key is not None else os.getenv("CLERK_JWT_KEY", "").strip()
        ) or None

        if authorized_parties is not None:
            self.authorized_parties = [p.rstrip("/") for p in authorized_parties if p.strip()]
        else:
            env_azp = os.getenv("CLERK_AUTHORIZED_PARTY", "") or os.getenv("FRONTEND_ORIGIN", "")
            self.authorized_parties = _parse_authorized_parties(env_azp)

        self._sdk = sdk_client

    def _get_sdk(self) -> Any:
        if self._sdk is not None:
            return self._sdk
        if not self.secret_key:
            raise ClerkAuthenticationError(
                "Backend authentication is not configured: CLERK_SECRET_KEY is missing.",
                code="server_not_configured",
            )
        self._sdk = Clerk(bearer_auth=self.secret_key)
        return self._sdk

    def authenticate_request(self, request: Any) -> AuthenticatedIdentity:
        """Verify a Clerk session token on an incoming HTTP request object."""
        headers = getattr(request, "headers", None)
        auth_header = headers.get("authorization") if headers is not None else None
        extract_bearer_token(auth_header)

        sdk = self._get_sdk()
        options = AuthenticateRequestOptions(
            secret_key=self.secret_key or None,
            jwt_key=self.jwt_key,
            authorized_parties=self.authorized_parties or None,
            accepts_token=["session_token"],
        )

        try:
            request_state = sdk.authenticate_request(request, options)
        except Exception as exc:
            raise ClerkAuthenticationError(
                f"Clerk token verification failed: {type(exc).__name__}",
                code="verification_error",
            ) from exc

        if not getattr(request_state, "is_signed_in", False):
            raw_reason = getattr(request_state, "reason", None)
            reason_text = getattr(raw_reason, "name", None) or str(raw_reason or "invalid_token")
            raise ClerkAuthenticationError(
                f"Invalid or expired Clerk session token ({reason_text}).",
                code=str(reason_text).lower(),
            )

        payload = getattr(request_state, "payload", None) or {}
        if not isinstance(payload, dict):
            raise ClerkAuthenticationError(
                "Verified token payload is malformed.",
                code="invalid_payload",
            )

        clerk_user_id = str(payload.get("sub") or "").strip()
        if not clerk_user_id:
            raise ClerkAuthenticationError(
                "Verified session token is missing subject (sub) claim.",
                code="missing_sub",
            )

        session_id = str(payload.get("sid") or "").strip() or None
        name, email = _extract_profile_from_claims(payload)

        return AuthenticatedIdentity(
            clerk_user_id=clerk_user_id,
            session_id=session_id,
            email=email,
            name=name,
            claims=dict(payload),
        )

    def get_user(self, clerk_user_id: str) -> dict[str, Any] | None:
        """Fetch authoritative user identity, profile, and `publicMetadata.role` from Clerk."""
        sdk = self._get_sdk()
        try:
            raw_user = sdk.users.get(user_id=clerk_user_id)
        except Exception as exc:
            # Treat explicit 404/not-found as None; re-raise unexpected API failures.
            status_code = getattr(exc, "status_code", None)
            if status_code == 404:
                return None
            raise
        if raw_user is None:
            return None
        return serialize_clerk_user(raw_user)

    def list_users(self, limit: int = 100) -> list[dict[str, Any]]:
        """List users directly from the Clerk Backend API."""
        sdk = self._get_sdk()
        safe_limit = max(1, min(int(limit), 500))
        response = sdk.users.list(request={"limit": safe_limit})
        # Handle both plain list and paginated page objects cleanly.
        if isinstance(response, list):
            raw_users = response
        else:
            raw_users = getattr(response, "data", None) or list(response or [])
        return [serialize_clerk_user(u) for u in raw_users]

    def update_user_role(self, clerk_user_id: str, new_role: str) -> dict[str, Any]:
        """Persist a trusted role strictly in Clerk's backend-controlled `publicMetadata`."""
        normalized_role = str(new_role or "").strip().capitalize()
        if normalized_role not in VALID_ROLES:
            raise ValueError(
                f"Invalid role {new_role!r}. Expected one of: {', '.join(sorted(VALID_ROLES))}."
            )
        sdk = self._get_sdk()
        updated_user = sdk.users.update_metadata(
            user_id=clerk_user_id,
            public_metadata={"role": normalized_role},
        )
        return serialize_clerk_user(updated_user)

    def ensure_user_role(
        self,
        clerk_user_id: str,
        *,
        initial_admin_clerk_user_id: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Return authoritative Clerk user and assign default role in `publicMetadata` if unset.

        - If `publicMetadata.role` already holds a valid role, it is returned untouched.
        - If unset/missing, assigns `Admin` ONLY when `clerk_user_id` matches the trusted
          server-side `INITIAL_ADMIN_CLERK_USER_ID` env var; otherwise assigns `Employee`.
        - Never reads `unsafeMetadata` or frontend-supplied role values.

        Returns `(user_dict, role_initialized_flag)`.
        """
        user = self.get_user(clerk_user_id)
        if user is None:
            raise ClerkAuthenticationError(
                f"Verified Clerk user '{clerk_user_id}' could not be retrieved.",
                code="user_not_found",
            )

        if user["role"] in VALID_ROLES:
            return user, False

        configured_admin_id = (
            initial_admin_clerk_user_id
            if initial_admin_clerk_user_id is not None
            else os.getenv("INITIAL_ADMIN_CLERK_USER_ID", "").strip()
        )
        initial_role = (
            "Admin"
            if (configured_admin_id and clerk_user_id == configured_admin_id)
            else DEFAULT_ROLE
        )
        updated = self.update_user_role(clerk_user_id, initial_role)
        return updated, True
