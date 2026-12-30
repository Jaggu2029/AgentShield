"""Complete 3-role Clerk RBAC test suite (Employee, Manager, Admin).

Covers all 15 required authentication and RBAC scenarios using mocked Clerk SDK
responses (no real Clerk keys or internet access required).
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield.authentication import (
    AuthenticatedIdentity,
    ClerkAuthenticationError,
    ClerkAuthenticator,
    RoleManager,
)
from agentshield.policy_engine import DEFAULT_POLICY_PATH
from api_server import create_app


class _FakeUsersAPI:
    def __init__(self, users: dict[str, SimpleNamespace]) -> None:
        self.users = users

    def get(self, *, user_id: str):
        if user_id not in self.users:
            err = RuntimeError("Not found")
            err.status_code = 404
            raise err
        return self.users[user_id]

    def list(self, *, request=None):
        return list(self.users.values())

    def update_metadata(
        self,
        *,
        user_id: str,
        public_metadata=None,
        private_metadata=None,
        unsafe_metadata=None,
    ):
        user = self.users[user_id]
        merged = dict(user.public_metadata or {})
        if public_metadata:
            merged.update(public_metadata)
        user.public_metadata = merged
        return user


class _StubClerkAuth(ClerkAuthenticator):
    def __init__(self, token_map: dict[str, str], users: dict[str, SimpleNamespace]) -> None:
        super().__init__(
            secret_key="sk_test_mock",
            authorized_parties=["http://localhost:5173"],
            sdk_client=SimpleNamespace(users=_FakeUsersAPI(users)),
        )
        self._token_map = token_map
        self.users = users

    def authenticate_request(self, request):
        header = request.headers.get("authorization")
        if not header or not header.lower().startswith("bearer "):
            raise ClerkAuthenticationError("Missing Authorization header.", code="missing_token")
        token = header.split(" ", 1)[1].strip()
        if token not in self._token_map:
            raise ClerkAuthenticationError("Invalid token.", code="token_invalid")
        uid = self._token_map[token]
        return AuthenticatedIdentity(
            clerk_user_id=uid,
            session_id=f"sess_{uid}",
            claims={"sub": uid, "sid": f"sess_{uid}"},
        )


def _clerk_user(uid: str, name: str, email: str, public_meta: dict | None = None, unsafe_meta: dict | None = None):
    first, last = (name.split(" ", 1) + [""])[:2]
    return SimpleNamespace(
        id=uid,
        first_name=first,
        last_name=last,
        primary_email_address_id="em_1",
        email_addresses=[SimpleNamespace(id="em_1", email_address=email)],
        public_metadata=dict(public_meta or {}),
        unsafe_metadata=dict(unsafe_meta or {}),
        banned=False,
        locked=False,
        created_at=1700000000000,
        updated_at=1700000000000,
        last_sign_in_at=1700000000000,
    )


def _setup(monkeypatch):
    monkeypatch.setenv("INITIAL_ADMIN_CLERK_USER_ID", "")
    users = {
        "u_new": _clerk_user("u_new", "New User", "new@example.com"),
        "u_invalid": _clerk_user(
            "u_invalid", "Bad Meta", "bad@example.com", public_meta={"role": "SuperHacker"}
        ),
        "u_emp": _clerk_user(
            "u_emp",
            "Emp User",
            "emp@example.com",
            public_meta={"role": "Employee"},
            unsafe_meta={"role": "Admin"},
        ),
        "u_mgr": _clerk_user(
            "u_mgr", "Mgr User", "mgr@example.com", public_meta={"role": "Manager"}
        ),
        "u_adm": _clerk_user(
            "u_adm", "Adm User", "adm@example.com", public_meta={"role": "Admin"}
        ),
    }
    tokens = {
        "tok_new": "u_new",
        "tok_invalid": "u_invalid",
        "tok_emp": "u_emp",
        "tok_mgr": "u_mgr",
        "tok_adm": "u_adm",
    }
    auth = _StubClerkAuth(tokens, users)
    app = create_app(db_path=":memory:", authenticator=auth)
    return TestClient(app), app, auth


def test_01_new_user_receives_employee_by_default(monkeypatch):
    client, _, auth = _setup(monkeypatch)
    res = client.get("/api/auth/me", headers={"Authorization": "Bearer tok_new"})
    assert res.status_code == 200
    assert res.json()["user"]["role"] == "Employee"
    assert auth.users["u_new"].public_metadata == {"role": "Employee"}


def test_02_03_04_all_three_roles_can_sign_in(monkeypatch):
    client, _, _ = _setup(monkeypatch)
    for tok, expected_role in [
        ("tok_emp", "Employee"),
        ("tok_mgr", "Manager"),
        ("tok_adm", "Admin"),
    ]:
        res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"})
        assert res.status_code == 200
        assert res.json()["user"]["role"] == expected_role


def test_05_employee_cannot_access_manager_endpoints(monkeypatch):
    client, _, _ = _setup(monkeypatch)
    res = client.get("/api/audit-logs/team", headers={"Authorization": "Bearer tok_emp"})
    assert res.status_code == 403


def test_06_employee_cannot_access_admin_endpoints(monkeypatch):
    client, _, _ = _setup(monkeypatch)
    hdr = {"Authorization": "Bearer tok_emp"}
    assert client.get("/api/auth/users", headers=hdr).status_code == 403
    assert client.patch("/api/auth/users/u_new/role", headers=hdr, json={"role": "Manager"}).status_code == 403
    assert client.get("/api/policies", headers=hdr).status_code == 403
    assert client.patch("/api/policies/R002_CONFIDENTIAL_EXTERNAL_LEAK", headers=hdr, json={"enabled": False}).status_code == 403


def test_07_manager_can_access_team_logs_but_not_admin_endpoints(monkeypatch):
    client, app, _ = _setup(monkeypatch)
    # Seed an Employee log and an Admin-only role-change log.
    app.state.services.audit_logger.log_event(
        event_type="agentshield.tool_allowed",
        action="read_file",
        user_id="u_emp",
        decision="ALLOW",
        reason="Employee read notes.txt",
    )
    app.state.services.audit_logger.log_event(
        event_type="authorization.role_changed",
        action="change_user_role",
        user_id="u_adm",
        decision="ALLOW",
        reason="Admin changed role",
    )

    hdr = {"Authorization": "Bearer tok_mgr"}
    team_res = client.get("/api/audit-logs/team", headers=hdr)
    assert team_res.status_code == 200
    assert team_res.json()["scope"] == "team"
    event_types = {row["event_type"] for row in team_res.json()["logs"]}
    assert "agentshield.tool_allowed" in event_types
    assert "authorization.role_changed" not in event_types  # Admin-only event hidden!

    # Manager MUST be blocked from Admin endpoints with 403.
    assert client.get("/api/auth/users", headers=hdr).status_code == 403
    assert client.patch("/api/auth/users/u_emp/role", headers=hdr, json={"role": "Manager"}).status_code == 403
    assert client.get("/api/policies", headers=hdr).status_code == 403
    assert client.patch("/api/policies/R002_CONFIDENTIAL_EXTERNAL_LEAK", headers=hdr, json={"enabled": False}).status_code == 403


def test_08_admin_can_access_all_admin_endpoints_and_manage_policies(monkeypatch, tmp_path):
    # Work on a temp copy of security_rules.yaml so the real file is never altered.
    temp_policy = tmp_path / "security_rules.yaml"
    shutil.copy2(DEFAULT_POLICY_PATH, temp_policy)
    monkeypatch.setattr("api.policy_routes.DEFAULT_POLICY_PATH", temp_policy)

    client, app, _ = _setup(monkeypatch)
    hdr = {"Authorization": "Bearer tok_adm"}
    assert client.get("/api/auth/users", headers=hdr).status_code == 200
    assert client.get("/api/audit-logs/team", headers=hdr).status_code == 200
    assert client.get("/api/audit-logs", headers=hdr).status_code == 200

    policies_res = client.get("/api/policies", headers=hdr)
    assert policies_res.status_code == 200
    assert len(policies_res.json()["rules"]) > 0

    toggle_res = client.patch(
        "/api/policies/R009_SAFE_EXTERNAL_PUBLIC_EMAIL",
        headers=hdr,
        json={"enabled": False},
    )
    assert toggle_res.status_code == 200
    assert toggle_res.json()["rule"]["enabled"] is False
    # Policy change must be recorded in SQLite audit_logs.
    policy_logs = app.state.services.audit_logger.get_logs(event_type="authorization.policy_updated")
    assert len(policy_logs) == 1


def test_09_10_11_only_admin_can_change_roles_and_users_cannot_self_promote(monkeypatch):
    client, app, auth = _setup(monkeypatch)

    # Employee cannot change own role.
    assert (
        client.patch(
            "/api/auth/users/u_emp/role",
            headers={"Authorization": "Bearer tok_emp"},
            json={"role": "Admin"},
        ).status_code
        == 403
    )
    # Manager cannot change own role.
    assert (
        client.patch(
            "/api/auth/users/u_mgr/role",
            headers={"Authorization": "Bearer tok_mgr"},
            json={"role": "Admin"},
        ).status_code
        == 403
    )

    # Admin promotes Employee -> Manager, demotes Manager -> Employee, promotes/revokes Admin.
    adm_hdr = {"Authorization": "Bearer tok_adm"}
    r1 = client.patch("/api/auth/users/u_emp/role", headers=adm_hdr, json={"role": "Manager"})
    assert r1.status_code == 200
    assert auth.users["u_emp"].public_metadata["role"] == "Manager"

    r2 = client.patch("/api/auth/users/u_emp/role", headers=adm_hdr, json={"role": "Employee"})
    assert r2.status_code == 200
    assert auth.users["u_emp"].public_metadata["role"] == "Employee"

    r3 = client.patch("/api/auth/users/u_mgr/role", headers=adm_hdr, json={"role": "Admin"})
    assert r3.status_code == 200
    assert auth.users["u_mgr"].public_metadata["role"] == "Admin"

    r4 = client.patch("/api/auth/users/u_mgr/role", headers=adm_hdr, json={"role": "Manager"})
    assert r4.status_code == 200
    assert auth.users["u_mgr"].public_metadata["role"] == "Manager"

    # Every role change logged in SQLite audit_logs.
    role_logs = app.state.services.audit_logger.get_logs(event_type="authorization.role_changed")
    assert len(role_logs) == 4


def test_12_frontend_cannot_spoof_role(monkeypatch):
    client, _, auth = _setup(monkeypatch)
    res = client.get(
        "/api/auth/me",
        headers={
            "Authorization": "Bearer tok_emp",
            "X-User-Role": "Admin",
            "X-Role": "Admin",
            "X-User-Id": "u_adm",
        },
    )
    assert res.status_code == 200
    assert res.json()["user"]["role"] == "Employee"
    assert res.json()["user"]["clerk_user_id"] == "u_emp"
    assert auth.users["u_emp"].public_metadata["role"] == "Employee"


def test_13_invalid_or_missing_role_defaults_safely_to_employee(monkeypatch):
    client, _, auth = _setup(monkeypatch)
    # Invalid role in Clerk publicMetadata is replaced with safe Employee default!
    res = client.get("/api/auth/me", headers={"Authorization": "Bearer tok_invalid"})
    assert res.status_code == 200
    assert res.json()["user"]["role"] == "Employee"
    assert auth.users["u_invalid"].public_metadata["role"] == "Employee"

    # Direct RoleManager.build_user_context also fails safely to Employee.
    rm = RoleManager(auth)
    ctx = rm.build_user_context({"clerk_user_id": "x", "role": "TotallyBogusRole"})
    assert ctx.role == "Employee"


def test_14_15_unauthenticated_returns_401_and_unauthorized_returns_403(monkeypatch):
    client, _, _ = _setup(monkeypatch)
    # 401 Unauthenticated across all protected endpoints.
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/users").status_code == 401
    assert client.get("/api/audit-logs").status_code == 401
    assert client.get("/api/audit-logs/team").status_code == 401
    assert client.get("/api/policies").status_code == 401
    assert client.patch("/api/auth/users/u_emp/role", json={"role": "Admin"}).status_code == 401

    # 403 Unauthorized for authenticated low-privilege callers.
    assert client.get("/api/audit-logs/team", headers={"Authorization": "Bearer tok_emp"}).status_code == 403
    assert client.get("/api/auth/users", headers={"Authorization": "Bearer tok_mgr"}).status_code == 403
    assert client.get("/api/policies", headers={"Authorization": "Bearer tok_mgr"}).status_code == 403

