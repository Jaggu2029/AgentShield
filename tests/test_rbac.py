"""Unit tests for Clerk `publicMetadata`-backed RBAC and audit-only SQLite."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield.authentication import (
    ClerkAuthAdapter,
    ClerkAuthenticator,
    RoleManager,
    RolePermissionError,
)
from database.database import Database


class _FakeUsersStore:
    def __init__(self) -> None:
        self.users: dict[str, SimpleNamespace] = {}
        self.last_update_unsafe = None

    def add(
        self,
        user_id: str,
        *,
        email: str = "u@example.com",
        name: str = "User",
        public_metadata: dict | None = None,
        unsafe_metadata: dict | None = None,
    ):
        parts = name.split(" ", 1)
        first = parts[0]
        last = parts[1] if len(parts) > 1 else ""
        self.users[user_id] = SimpleNamespace(
            id=user_id,
            first_name=first,
            last_name=last,
            primary_email_address_id="em_1",
            email_addresses=[SimpleNamespace(id="em_1", email_address=email)],
            public_metadata=dict(public_metadata or {}),
            unsafe_metadata=dict(unsafe_metadata or {}),
            banned=False,
            locked=False,
            created_at=1700000000000,
            updated_at=1700000000000,
            last_sign_in_at=1700000000000,
        )

    def get(self, *, user_id: str):
        if user_id not in self.users:
            err = RuntimeError("not found")
            err.status_code = 404
            raise err
        return self.users[user_id]

    def list(self, *, request=None):
        return list(self.users.values())

    def update_metadata(self, *, user_id: str, public_metadata=None, private_metadata=None, unsafe_metadata=None):
        self.last_update_unsafe = unsafe_metadata
        user = self.users[user_id]
        merged = dict(user.public_metadata or {})
        if public_metadata:
            merged.update(public_metadata)
        user.public_metadata = merged
        return user


def _make_rbac():
    store = _FakeUsersStore()
    fake_sdk = SimpleNamespace(users=store)
    clerk_auth = ClerkAuthenticator(secret_key="sk_test_dummy", sdk_client=fake_sdk)
    rm = RoleManager(clerk_auth)
    adapter = ClerkAuthAdapter(clerk_auth, role_manager=rm)
    return store, clerk_auth, rm, adapter


def test_sqlite_contains_audit_and_gmail_tables():
    db = Database(db_path=":memory:")
    assert db.list_tables() == [
        "audit_logs",
        "gmail_connections",
        "gmail_oauth_states",
    ]


def test_new_user_receives_employee_in_clerk_public_metadata_idempotently():
    store, _, rm, _ = _make_rbac()
    store.add(
        "user_emp_1",
        email="bob@example.com",
        name="Bob",
        public_metadata={},
        unsafe_metadata={"role": "Admin"},  # Must be ignored!
    )

    user1, initialized1 = rm.ensure_verified_user("user_emp_1", initial_admin_clerk_user_id="")
    user2, initialized2 = rm.ensure_verified_user("user_emp_1", initial_admin_clerk_user_id="")

    assert initialized1 is True
    assert initialized2 is False
    assert user1["role"] == "Employee"
    assert user2["role"] == "Employee"
    assert store.users["user_emp_1"].public_metadata == {"role": "Employee"}
    assert store.last_update_unsafe is None


def test_initial_admin_bootstrap_promotes_only_configured_clerk_id():
    store, _, rm, _ = _make_rbac()
    store.add("user_first_admin", email="ada@example.com", name="Ada")
    store.add("user_regular", email="charlie@example.com", name="Charlie")

    admin_user, _ = rm.ensure_verified_user(
        "user_first_admin", initial_admin_clerk_user_id="user_first_admin"
    )
    normal_user, _ = rm.ensure_verified_user(
        "user_regular", initial_admin_clerk_user_id="user_first_admin"
    )

    assert admin_user["role"] == "Admin"
    assert normal_user["role"] == "Employee"
    assert store.users["user_first_admin"].public_metadata["role"] == "Admin"


def test_employee_and_manager_denied_admin_operations():
    store, _, rm, adapter = _make_rbac()
    store.add("u_emp", email="e@example.com", public_metadata={"role": "Employee"})
    store.add("u_mgr", email="m@example.com", public_metadata={"role": "Manager"})

    emp = rm.get_user_context("u_emp")
    mgr = rm.get_user_context("u_mgr")

    assert rm.can_manage_roles(emp) is False
    assert rm.can_view_all_audit_logs(emp) is False
    assert adapter.authorize_tool(emp, "delete_file", {"name": "notes.txt"}).authorized is False
    assert adapter.authorize_tool(emp, "read_file", {"name": "secret.txt"}).authorized is False

    assert rm.can_manage_roles(mgr) is False
    assert rm.can_view_all_audit_logs(mgr) is False
    assert adapter.authorize_tool(mgr, "delete_file", {"name": "notes.txt"}).authorized is False
    assert adapter.authorize_tool(mgr, "export_report", {}).authorized is True


def test_admin_changes_role_via_clerk_and_cannot_self_modify():
    store, _, rm, adapter = _make_rbac()
    store.add("u_adm", email="a@example.com", public_metadata={"role": "Admin"})
    store.add("u_emp", email="e@example.com", public_metadata={"role": "Employee"})

    admin = rm.get_user_context("u_adm")
    emp = rm.get_user_context("u_emp")

    assert rm.can_manage_roles(admin) is True
    assert rm.can_view_all_audit_logs(admin) is True
    assert adapter.authorize_tool(admin, "delete_file", {"name": "notes.txt"}).authorized is True

    # Employee cannot promote themselves.
    with pytest.raises(RolePermissionError):
        rm.change_user_role(actor=emp, target_clerk_user_id="u_emp", new_role="Admin")

    # Admin cannot modify their own role via API endpoint.
    with pytest.raises(RolePermissionError):
        rm.change_user_role(actor=admin, target_clerk_user_id="u_adm", new_role="Employee")

    # Admin updates another user's role in Clerk publicMetadata; adapter sees it immediately.
    updated, old_role = rm.change_user_role(
        actor=admin, target_clerk_user_id="u_emp", new_role="Manager"
    )
    assert old_role == "Employee"
    assert updated["role"] == "Manager"
    assert store.users["u_emp"].public_metadata["role"] == "Manager"
    assert adapter.authorize_tool(emp, "export_report", {}).authorized is True
