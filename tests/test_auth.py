"""Unit tests for Clerk session verification and `publicMetadata` role operations."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield.authentication import (
    ClerkAuthenticationError,
    ClerkAuthenticator,
    extract_bearer_token,
    extract_trusted_role,
    serialize_clerk_user,
)


class _FakeRequest:
    def __init__(self, headers: dict[str, str] | None = None) -> None:
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}


class _FakeUsersAPI:
    def __init__(self, users: dict[str, SimpleNamespace] | None = None) -> None:
        self.users = users or {}
        self.last_update_kwargs = None

    def get(self, *, user_id: str):
        if user_id not in self.users:
            err = RuntimeError("Not found")
            err.status_code = 404
            raise err
        return self.users[user_id]

    def list(self, *, request=None):
        return list(self.users.values())

    def update_metadata(self, *, user_id: str, public_metadata=None, private_metadata=None, unsafe_metadata=None):
        self.last_update_kwargs = {
            "user_id": user_id,
            "public_metadata": public_metadata,
            "private_metadata": private_metadata,
            "unsafe_metadata": unsafe_metadata,
        }
        user = self.users[user_id]
        merged = dict(user.public_metadata or {})
        if public_metadata:
            merged.update(public_metadata)
        user.public_metadata = merged
        return user


class _FakeClerkSDK:
    def __init__(self, state_to_return=None, users: dict[str, SimpleNamespace] | None = None) -> None:
        self.state_to_return = state_to_return
        self.last_options = None
        self.last_request = None
        self.users = _FakeUsersAPI(users)

    def authenticate_request(self, request, options):
        self.last_request = request
        self.last_options = options
        return self.state_to_return


def _make_clerk_user(
    user_id: str,
    *,
    email: str = "alice@example.com",
    first_name: str = "Alice",
    last_name: str = "Smith",
    public_metadata: dict | None = None,
    unsafe_metadata: dict | None = None,
    banned: bool = False,
    locked: bool = False,
):
    return SimpleNamespace(
        id=user_id,
        first_name=first_name,
        last_name=last_name,
        primary_email_address_id="em_1",
        email_addresses=[SimpleNamespace(id="em_1", email_address=email)],
        public_metadata=public_metadata if public_metadata is not None else {},
        unsafe_metadata=unsafe_metadata if unsafe_metadata is not None else {},
        banned=banned,
        locked=locked,
        created_at=1700000000000,
        updated_at=1700000001000,
        last_sign_in_at=1700000002000,
    )


def test_valid_clerk_session_accepted_and_claims_extracted():
    state = SimpleNamespace(
        is_signed_in=True,
        reason=None,
        payload={
            "sub": "user_verified_123",
            "sid": "sess_abc",
            "email": "alice@example.com",
            "name": "Alice Smith",
        },
    )
    fake_sdk = _FakeClerkSDK(state)
    auth = ClerkAuthenticator(
        secret_key="sk_test_dummy",
        authorized_parties=["http://localhost:5173"],
        sdk_client=fake_sdk,
    )

    req = _FakeRequest(
        headers={
            "Authorization": "Bearer valid.session.jwt",
            "X-User-Id": "attacker_spoofed_id",
            "X-User-Role": "Admin",
        }
    )
    identity = auth.authenticate_request(req)

    assert identity.clerk_user_id == "user_verified_123"
    assert identity.session_id == "sess_abc"
    assert identity.email == "alice@example.com"
    assert identity.name == "Alice Smith"
    assert fake_sdk.last_options.accepts_token == ["session_token"]
    assert fake_sdk.last_options.authorized_parties == ["http://localhost:5173"]


def test_missing_token_rejected():
    auth = ClerkAuthenticator(secret_key="sk_test_dummy", sdk_client=_FakeClerkSDK(None))
    with pytest.raises(ClerkAuthenticationError) as exc_info:
        auth.authenticate_request(_FakeRequest(headers={}))
    assert exc_info.value.code == "missing_token"


def test_non_bearer_header_rejected():
    with pytest.raises(ClerkAuthenticationError):
        extract_bearer_token("Basic abc123")
    with pytest.raises(ClerkAuthenticationError):
        extract_bearer_token("Bearer ")


def test_invalid_token_rejected():
    state = SimpleNamespace(
        is_signed_in=False,
        reason=SimpleNamespace(name="TOKEN_INVALID"),
        payload=None,
    )
    auth = ClerkAuthenticator(secret_key="sk_test_dummy", sdk_client=_FakeClerkSDK(state))
    with pytest.raises(ClerkAuthenticationError) as exc_info:
        auth.authenticate_request(_FakeRequest(headers={"Authorization": "Bearer bad.token"}))
    assert "TOKEN_INVALID" in exc_info.value.reason


def test_expired_token_rejected():
    state = SimpleNamespace(
        is_signed_in=False,
        reason=SimpleNamespace(name="TOKEN_EXPIRED"),
        payload=None,
    )
    auth = ClerkAuthenticator(secret_key="sk_test_dummy", sdk_client=_FakeClerkSDK(state))
    with pytest.raises(ClerkAuthenticationError) as exc_info:
        auth.authenticate_request(_FakeRequest(headers={"Authorization": "Bearer expired.token"}))
    assert "TOKEN_EXPIRED" in exc_info.value.reason


def test_missing_sub_claim_rejected():
    state = SimpleNamespace(is_signed_in=True, reason=None, payload={"sid": "sess_no_sub"})
    auth = ClerkAuthenticator(secret_key="sk_test_dummy", sdk_client=_FakeClerkSDK(state))
    with pytest.raises(ClerkAuthenticationError) as exc_info:
        auth.authenticate_request(_FakeRequest(headers={"Authorization": "Bearer valid.no.sub"}))
    assert exc_info.value.code == "missing_sub"


def test_no_fake_auth_fallback_when_secret_key_missing(monkeypatch):
    monkeypatch.delenv("CLERK_SECRET_KEY", raising=False)
    auth = ClerkAuthenticator(secret_key="")
    with pytest.raises(ClerkAuthenticationError) as exc_info:
        auth.authenticate_request(_FakeRequest(headers={"Authorization": "Bearer some.token"}))
    assert exc_info.value.code == "server_not_configured"


def test_unsafe_metadata_is_never_trusted_for_roles():
    user = _make_clerk_user(
        "user_spoof",
        public_metadata={},
        unsafe_metadata={"role": "Admin"},
    )
    serialized = serialize_clerk_user(user)
    assert serialized["role"] is None
    assert extract_trusted_role(user.public_metadata) is None

    fake_sdk = _FakeClerkSDK(users={"user_spoof": user})
    auth = ClerkAuthenticator(secret_key="sk_test_dummy", sdk_client=fake_sdk)

    # First backend access assigns default Employee strictly via public_metadata!
    updated, initialized = auth.ensure_user_role(
        "user_spoof", initial_admin_clerk_user_id=""
    )
    assert initialized is True
    assert updated["role"] == "Employee"
    assert fake_sdk.users.last_update_kwargs["public_metadata"] == {"role": "Employee"}
    assert fake_sdk.users.last_update_kwargs["unsafe_metadata"] is None
