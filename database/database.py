"""SQLite audit-log database for AgentShield.

Architecture decision:
- Clerk is the single source of truth for user identity, profile info, and roles.
- SQLite is used ONLY for immutable security audit logs (`audit_logs` table),
  storing each verified Clerk user ID directly in `user_id`.

All queries use parameterized SQLite statements to prevent SQL injection.
"""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_default_database_path() -> str:
    """Resolve DATABASE_PATH from env or default to AgentShield/agentshield.db."""
    env_path = os.getenv("DATABASE_PATH", "").strip()
    if env_path:
        if env_path == ":memory:":
            return env_path
        path = Path(env_path)
        if not path.is_absolute():
            return str(Path(__file__).resolve().parent.parent / path)
        return str(path)
    return str(Path(__file__).resolve().parent.parent / "agentshield.db")


class Database:
    """Lightweight append-only SQLite wrapper managing ONLY the `audit_logs` table."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = str(db_path) if db_path is not None else get_default_database_path()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # Keep one shared connection for :memory: databases used in tests.
        self._memory_conn: sqlite3.Connection | None = (
            self._open_connection() if self.db_path == ":memory:" else None
        )
        self.init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if self._memory_conn is not None:
            try:
                yield self._memory_conn
                self._memory_conn.commit()
            except Exception:
                self._memory_conn.rollback()
                raise
            return

        conn = self._open_connection()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def close(self) -> None:
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def init_schema(self) -> None:
        """Create ONLY the `audit_logs` table and its indexes."""
        with self._connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    audit_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    user_id TEXT,
                    clerk_session_id TEXT,
                    request_id TEXT,
                    event_type TEXT NOT NULL,
                    tool_name TEXT,
                    action TEXT NOT NULL,
                    decision TEXT,
                    rule_id TEXT,
                    reason TEXT NOT NULL DEFAULT '',
                    sensitivity TEXT,
                    provenance_json TEXT NOT NULL DEFAULT '{}',
                    execution_status TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs (user_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_logs_decision ON audit_logs (decision)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type ON audit_logs (event_type)"
            )

    def list_tables(self) -> list[str]:
        """Return table names in this SQLite database (useful for verification/tests)."""
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        return sorted(row["name"] for row in rows)

    def insert_audit_log(
        self,
        *,
        event_type: str,
        action: str,
        reason: str = "",
        user_id: str | None = None,
        clerk_session_id: str | None = None,
        request_id: str | None = None,
        tool_name: str | None = None,
        decision: str | None = None,
        rule_id: str | None = None,
        sensitivity: str | None = None,
        provenance: dict[str, Any] | list[Any] | None = None,
        execution_status: str | None = None,
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Append a single immutable audit event into SQLite (user_id = Clerk user ID)."""
        audit_id = f"aud_{uuid.uuid4().hex[:16]}"
        ts = timestamp or _utc_now_iso()
        prov_json = json.dumps(provenance or {}, default=str)
        details_json = json.dumps(details or {}, default=str)

        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    audit_id, timestamp, user_id, clerk_session_id, request_id,
                    event_type, tool_name, action, decision, rule_id, reason,
                    sensitivity, provenance_json, execution_status, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    ts,
                    user_id,
                    clerk_session_id,
                    request_id,
                    event_type,
                    tool_name,
                    action,
                    decision,
                    rule_id,
                    reason,
                    sensitivity,
                    prov_json,
                    execution_status,
                    details_json,
                ),
            )

        return {
            "audit_id": audit_id,
            "timestamp": ts,
            "user_id": user_id,
            "clerk_session_id": clerk_session_id,
            "request_id": request_id,
            "event_type": event_type,
            "tool_name": tool_name,
            "action": action,
            "decision": decision,
            "rule_id": rule_id,
            "reason": reason,
            "sensitivity": sensitivity,
            "provenance": provenance or {},
            "execution_status": execution_status,
            "details": details or {},
        }

    def query_audit_logs(
        self,
        *,
        user_id: str | None = None,
        decision: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Read audit records using parameterized filters (append-only, no delete API)."""
        clauses: list[str] = []
        params: list[Any] = []

        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)
        if decision:
            clauses.append("UPPER(decision) = UPPER(?)")
            params.append(decision)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)

        sql = "SELECT * FROM audit_logs"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY timestamp DESC LIMIT ?"
        safe_limit = max(1, min(int(limit), 500))
        params.append(safe_limit)

        with self._connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["provenance"] = json.loads(item.pop("provenance_json", "{}") or "{}")
            except json.JSONDecodeError:
                item["provenance"] = {}
            try:
                item["details"] = json.loads(item.pop("details_json", "{}") or "{}")
            except json.JSONDecodeError:
                item["details"] = {}
            results.append(item)
        return results
