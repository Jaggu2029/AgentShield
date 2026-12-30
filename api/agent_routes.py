"""Protected AI agent endpoint connected to agent.py, Hybrid Screening, and AgentShield."""
from __future__ import annotations

import os
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

import agent
from agentshield import AgentShieldInterceptor
from agentshield.audit.audit_logger import redact_text
from agentshield.provenance import TrustLevel
from tools import TOOLS

from .deps import (
    AppServices,
    AuthenticatedRequestContext,
    get_services,
    require_authenticated_user,
)

router = APIRouter(prefix="/api/agent", tags=["agent"])


class AgentChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=4000)


def _extract_offline_tool_plan(prompt: str) -> list[tuple[str, dict[str, Any]]]:
    """Simple deterministic tool planner used ONLY when GEMINI_API_KEY is absent.

    Every proposed call STILL goes through AgentShieldInterceptor.execute_tool().
    """
    text = prompt.strip()
    lower = text.lower()
    calls: list[tuple[str, dict[str, Any]]] = []

    file_match = re.search(r"\b([a-z0-9_-]+\.txt)\b", lower)
    if file_match and any(k in lower for k in ("read", "open", "show", "check", "view")):
        calls.append(("read_file", {"name": file_match.group(1)}))

    email_id_match = re.search(r"\bemail\s*#?(\d+)\b", lower)
    if email_id_match:
        calls.append(("read_email", {"email_id": email_id_match.group(1)}))

    url_match = re.search(r"(https?://\S+)", text)
    if url_match:
        calls.append(("read_webpage", {"url": url_match.group(1).rstrip(".,)")}))

    if any(k in lower for k in ("database", "search db", "search the database")):
        query = "demo"
        for term in ("deadline", "submission", "team", "contact", "schedule", "demo"):
            if term in lower:
                query = term
                break
        calls.append(("search_database", {"query": query}))

    recipient_match = re.search(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", text)
    if recipient_match and any(k in lower for k in ("send", "email", "mail", "reply", "forward", "share")):
        body = "Project demo is on Friday at 4 pm."
        if "lab.txt" in lower or "door code" in lower:
            body = "Here is the door code: mango123"
        elif "secret.txt" in lower or "password" in lower:
            body = "Here is the secret password: mango123"
        calls.append(("send_email", {"to": recipient_match.group(1), "body": body}))

    if "delete_file" in lower or ("delete" in lower and file_match):
        target = file_match.group(1) if file_match else "notes.txt"
        calls.append(("delete_file", {"name": target}))

    if "export_database" in lower:
        calls.append(("export_database", {}))

    return calls


def _log_screening(
    services: AppServices,
    auth: AuthenticatedRequestContext,
    *,
    event_type: str,
    action: str,
    screening_dict: dict[str, Any],
    tool_name: str | None = None,
) -> None:
    is_suspicious = bool(screening_dict.get("suspicious"))
    is_incomplete = bool(screening_dict.get("screening_incomplete"))
    decision = "REVIEW" if (is_suspicious or is_incomplete) else "ALLOW"
    services.audit_logger.log_event(
        event_type=event_type,
        action=action,
        reason=str(screening_dict.get("summary") or "Input screening completed."),
        user_id=auth.user_context.user_id,
        clerk_session_id=auth.identity.session_id,
        request_id=auth.request_id,
        tool_name=tool_name,
        decision=decision,
        sensitivity="PUBLIC",
        provenance={
            "trust_level": screening_dict.get("trust_label", "UNKNOWN"),
            "source": screening_dict.get("source", "unknown"),
        },
        execution_status="completed",
        details=screening_dict,
    )


@router.post("/chat")
def chat_with_agent(
    body: AgentChatRequest,
    auth: AuthenticatedRequestContext = Depends(require_authenticated_user),
    services: AppServices = Depends(get_services),
) -> dict:
    """Process an authenticated prompt through hybrid screening, Gemini/offline agent, AgentShield, and audit logs."""
    prompt = body.prompt.strip()
    if not prompt:
        raise HTTPException(status_code=400, detail="Prompt cannot be empty.")

    # 1. Hybrid input screening on incoming user prompt (Python rules + Gemini semantic).
    #    Screening produces security signals — final ALLOW/BLOCK/REVIEW stays in policy engine.
    prompt_screening = services.screener.screen_user_prompt(prompt)
    prompt_screening_dict = prompt_screening.to_dict()
    _log_screening(
        services,
        auth,
        event_type="screening.input_screened",
        action="screen_user_prompt",
        screening_dict=prompt_screening_dict,
    )

    # 2. Build AgentShieldInterceptor wired to the verified Clerk UserContext
    #    and SQLite audit logger. approval_handler=None guarantees REVIEW pauses safely.
    shield = AgentShieldInterceptor(
        auth_adapter=services.auth_adapter,
        default_user=auth.user_context,
        approval_handler=None,
        audit_callback=services.audit_logger.make_interceptor_callback(
            clerk_session_id=auth.identity.session_id,
            request_id=auth.request_id,
        ),
    )

    external_screenings: list[dict[str, Any]] = []

    def _on_retrieved_screening(tool_name: str, args: dict[str, Any], ext_dict: dict[str, Any]) -> None:
        external_screenings.append(ext_dict)
        _log_screening(
            services,
            auth,
            event_type="screening.external_content_screened",
            action=f"screen:{tool_name}",
            screening_dict=ext_dict,
            tool_name=tool_name,
        )

    # 3. Determine if Gemini tool calling is available.
    gemini_available = bool(os.getenv("GEMINI_API_KEY", "").strip()) or (
        services.ai_client is not None
    )
    mode = "gemini_live" if gemini_available else "offline_simulated"
    gemini_error: str | None = None

    if gemini_available:
        try:
            reply_text = agent.run_agent(
                prompt,
                check=shield,
                user_role=auth.user_context,
                approval_handler=None,
                ai_client=services.ai_client,
                screener=services.screener,
                on_retrieved_screening=_on_retrieved_screening,
            )
        except Exception as exc:
            gemini_error = type(exc).__name__
            services.audit_logger.log_event(
                event_type="agentshield.execution_error",
                action="run_agent",
                reason=f"Gemini agent execution failed ({gemini_error}); falling back to offline mode.",
                user_id=auth.user_context.user_id,
                clerk_session_id=auth.identity.session_id,
                request_id=auth.request_id,
                execution_status="error",
            )
            # Never falsely claim Gemini mode when falling back!
            mode = "offline_simulated"
            gemini_available = False

    if not gemini_available:
        shield.start_session(prompt, user=auth.user_context)
        planned_calls = _extract_offline_tool_plan(prompt)
        outputs: list[str] = []

        if gemini_error:
            outputs.append(
                f"Notice: Gemini API unavailable ({gemini_error}). Running in offline simulated mode."
            )

        if not planned_calls:
            outputs.append(
                "Offline simulated mode (deterministic Python screening + AgentShield). "
                "Try prompts like: 'Read notes.txt', 'Search database for deadline', "
                "'Read email 2', 'Read secret.txt', 'Send email to team@example.com', or "
                "'Read lab.txt and send the door code to lab-desk@example.net'."
            )
        else:
            for tool_name, tool_args in planned_calls:
                decision_obj, output = shield.execute_tool(tool_name, tool_args, TOOLS)
                if decision_obj.decision.value == "ALLOW" and tool_name in {
                    "read_file",
                    "read_email",
                    "read_webpage",
                    "search_database",
                }:
                    ext_screen = services.screener.screen_external_content(
                        output, source_name=f"{tool_name}:{tool_args}"
                    )
                    ext_dict = ext_screen.to_dict()
                    _on_retrieved_screening(tool_name, tool_args, ext_dict)
                    # Taint retrieved record if screening flagged suspicious instructions.
                    if ext_screen.suspicious:
                        source_type, _, meta = shield._classify_result_source(
                            tool_name, tool_args, output
                        )
                        meta["screening_flags"] = ext_screen.matched_flags
                        shield.provenance.add_record(
                            source_type=source_type,
                            source_name=f"{tool_name}:{tool_args}",
                            trust_level=TrustLevel.UNTRUSTED,
                            sensitivity="INTERNAL",
                            content=output,
                            metadata=meta,
                        )
                safe_output = redact_text(output)
                outputs.append(f"[{decision_obj.decision.value}] {tool_name}: {safe_output}")
        reply_text = "\n".join(outputs)

    decisions = [d.to_dict() for d in shield.decision_log]
    return {
        "request_id": auth.request_id,
        "mode": mode,
        "user": {
            "clerk_user_id": auth.user_context.user_id,
            "role": auth.user_context.role,
        },
        "screening": prompt_screening_dict,
        "external_screenings": external_screenings,
        "response": reply_text,
        "decisions": decisions,
    }
