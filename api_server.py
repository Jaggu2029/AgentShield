"""FastAPI backend entry point for AgentShield.

Architecture:
- Clerk is the single source of truth for identity, profile data, and roles
  (stored in backend-controlled `publicMetadata.role`).
- SQLite is used ONLY for immutable security audit logs (`audit_logs`).

Run with:
    python -m uvicorn api_server:app --reload --port 8000
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from agentshield.audit import AuditLogger
from agentshield.authentication import ClerkAuthAdapter, ClerkAuthenticator, RoleManager
from agentshield.screening import GeminiSemanticScreener, HybridInputScreener
from api.agent_routes import router as agent_router
from api.audit_routes import router as audit_router
from api.auth_routes import router as auth_router
from api.deps import AppServices
from api.gmail_routes import router as gmail_router
from api.policy_routes import router as policy_router
from database.database import Database

# Load AgentShield/.env when present (never logs or prints secret values).
load_dotenv(Path(__file__).resolve().parent / ".env")


def _get_allowed_origins() -> list[str]:
    raw = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")
    origins = [origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()]
    # Never allow unrestricted wildcard CORS with credentials.
    return [o for o in origins if o != "*"] or ["http://localhost:5173"]


def create_app(
    *,
    db_path: str | None = None,
    authenticator: ClerkAuthenticator | None = None,
    ai_client: Any = None,
    screener: HybridInputScreener | None = None,
    allowed_origins: list[str] | None = None,
) -> FastAPI:
    """Create and wire the FastAPI app (supports clean dependency injection in tests)."""
    app = FastAPI(
        title="AgentShield API",
        description=(
            "Clerk-authenticated backend where Clerk owns identity/roles and "
            "SQLite stores security audit logs and encrypted per-user Gmail credentials."
        ),
        version="1.1.0",
    )

    origins = allowed_origins if allowed_origins is not None else _get_allowed_origins()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    db = Database(db_path=db_path)
    clerk_auth = authenticator or ClerkAuthenticator()
    role_manager = RoleManager(clerk_auth)
    auth_adapter = ClerkAuthAdapter(clerk_auth, role_manager=role_manager)
    audit_logger = AuditLogger(db)
    active_screener = screener or HybridInputScreener(
        semantic_screener=GeminiSemanticScreener()
    )

    app.state.services = AppServices(
        db=db,
        authenticator=clerk_auth,
        role_manager=role_manager,
        auth_adapter=auth_adapter,
        audit_logger=audit_logger,
        screener=active_screener,
        ai_client=ai_client,
    )

    @app.get("/api/health", tags=["health"])
    def health_check() -> dict:
        return {
            "status": "ok",
            "service": "AgentShield API",
            "clerk_configured": bool(clerk_auth.secret_key),
            "gemini_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
            "gmail_configured": all(
                os.getenv(name, "").strip()
                for name in (
                    "GOOGLE_CLIENT_ID",
                    "GOOGLE_CLIENT_SECRET",
                    "GMAIL_TOKEN_ENCRYPTION_KEY",
                )
            ),
            "gemini_model": os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite").strip(),
        }

    app.include_router(auth_router)
    app.include_router(agent_router)
    app.include_router(audit_router)
    app.include_router(policy_router)
    app.include_router(gmail_router)
    return app


app = create_app()
