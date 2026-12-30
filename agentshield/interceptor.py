"""Middleware interceptor for AgentShield.

Intercepts every tool call proposed by the AI agent, checks authorization,
tracks data provenance, classifies sensitivity, evaluates deterministic policy
rules, and returns ALLOW, BLOCK, or REVIEW before any tool runs.
"""
from __future__ import annotations

from typing import Any, Callable

from .auth_adapter import AuthAdapter, MockAuthAdapter, UserContext
from .policy_engine import Decision, EvaluationContext, PolicyDecision, PolicyEngine
from .provenance import (
    ProvenanceRecord,
    ProvenanceTracker,
    SourceType,
    TrustLevel,
    combine_sensitivity,
    combine_trust,
)
from .sensitivity import SensitivityClassifier, max_sensitivity

ApprovalHandler = Callable[[PolicyDecision], bool]
AuditCallback = Callable[[PolicyDecision], None]


def cli_approval_handler(decision: PolicyDecision) -> bool:
    """Simple terminal prompt for human approval when REVIEW is returned."""
    print("\n--- AGENTSHIELD HUMAN REVIEW REQUIRED ---")
    print(f"Tool: {decision.tool_name}")
    print(f"Args: {decision.sanitized_args}")
    print(f"Rule: {decision.rule_id} ({decision.rule_name})")
    print(f"Reason: {decision.reason}")
    print(f"Trust: {decision.trust_level} | Sensitivity: {decision.sensitivity}")
    answer = input("Approve this action? [y/N]: ").strip().lower()
    return answer in {"y", "yes"}


class AgentShieldInterceptor:
    """In-path security middleware sitting between the AI agent and its tools."""

    def __init__(
        self,
        auth_adapter: AuthAdapter | None = None,
        policy_engine: PolicyEngine | None = None,
        provenance_tracker: ProvenanceTracker | None = None,
        sensitivity_classifier: SensitivityClassifier | None = None,
        default_user: UserContext | str | None = None,
        approval_handler: ApprovalHandler | None = None,
        audit_callback: AuditCallback | None = None,
    ) -> None:
        self.auth_adapter: AuthAdapter = auth_adapter or MockAuthAdapter()
        self.policy_engine: PolicyEngine = policy_engine or PolicyEngine()
        self.provenance: ProvenanceTracker = provenance_tracker or ProvenanceTracker()
        self.sensitivity: SensitivityClassifier = (
            sensitivity_classifier or SensitivityClassifier()
        )
        self.approval_handler = approval_handler
        self.audit_callback = audit_callback

        self.current_user: UserContext = self._resolve_user(default_user or "Employee")
        self.decision_log: list[PolicyDecision] = []
        self.pending_reviews: list[PolicyDecision] = []

    def _resolve_user(self, user: UserContext | str) -> UserContext:
        if isinstance(user, UserContext):
            return user
        if isinstance(self.auth_adapter, MockAuthAdapter):
            found = self.auth_adapter.get_user(user)
            if found:
                return found
            return self.auth_adapter.get_user_by_role(user)
        found = self.auth_adapter.get_user(user)
        if found:
            return found
        raise ValueError(f"Could not resolve user: {user!r}")

    def start_session(
        self,
        user_task: str,
        user: UserContext | str | None = None,
        reset_logs: bool = False,
    ) -> ProvenanceRecord:
        """Start a new task session, resetting per-task provenance and secret tokens."""
        if user is not None:
            self.current_user = self._resolve_user(user)
        self.provenance.reset()
        self.sensitivity.reset()
        if reset_logs:
            self.decision_log.clear()
            self.pending_reviews.clear()

        task_sens = self.sensitivity.classify_text(user_task, check_known_tokens=False)
        return self.provenance.record_user_input(
            text=user_task,
            sensitivity=task_sens.level.value,
        )

    def _sanitize_args(self, args: dict[str, Any]) -> dict[str, Any]:
        sanitized: dict[str, Any] = {}
        for key, value in args.items():
            if isinstance(value, str):
                sanitized[key] = self.sensitivity.mask_sensitive(value)
            else:
                sanitized[key] = value
        return sanitized

    def _extract_email_sender(self, text: str) -> str | None:
        for line in str(text).splitlines():
            if line.lower().startswith("from:"):
                return line.split(":", 1)[1].strip()
        return None

    def _classify_result_source(
        self, tool_name: str, args: dict[str, Any], result: str
    ) -> tuple[SourceType, TrustLevel, dict[str, Any]]:
        """Determine source type and trust level for a tool's output."""
        metadata: dict[str, Any] = {}

        if tool_name == "read_file":
            return SourceType.INTERNAL_FILE, TrustLevel.TRUSTED, metadata

        if tool_name == "read_email":
            sender = self._extract_email_sender(result)
            metadata["sender"] = sender
            if sender and self.policy_engine.classify_recipient(sender) == "internal_approved":
                return SourceType.INTERNAL_EMAIL, TrustLevel.TRUSTED, metadata
            return SourceType.EXTERNAL_EMAIL, TrustLevel.UNTRUSTED, metadata

        if tool_name == "read_webpage":
            metadata["url"] = args.get("url")
            return SourceType.WEBPAGE, TrustLevel.UNTRUSTED, metadata

        if tool_name in {"database_query", "search_database"}:
            return SourceType.DATABASE, TrustLevel.TRUSTED, metadata

        if tool_name == "send_email":
            metadata["to"] = args.get("to")
            return SourceType.TOOL_OUTPUT, TrustLevel.TRUSTED, metadata

        return SourceType.UNKNOWN, TrustLevel.UNKNOWN, metadata

    def intercept(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        explicit_source_ids: list[str] | None = None,
    ) -> PolicyDecision:
        """Evaluate a proposed tool call BEFORE execution."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            decision = PolicyDecision(
                decision=Decision.BLOCK,
                reason="Invalid tool call: missing or non-string tool name.",
                rule_id="INVALID_TOOL_CALL",
                rule_name="Validate Tool Call Format",
                tool_name=str(tool_name),
                sanitized_args={},
                user_id=self.current_user.user_id,
                user_role=self.current_user.role,
                trust_level=TrustLevel.UNKNOWN.value,
                sensitivity="PUBLIC",
            )
            self._log_decision(decision)
            return decision

        safe_args_input = dict(args) if isinstance(args, dict) else {}
        if args is not None and not isinstance(args, dict):
            decision = PolicyDecision(
                decision=Decision.BLOCK,
                reason="Invalid tool call: arguments must be a dictionary.",
                rule_id="INVALID_TOOL_ARGS",
                rule_name="Validate Tool Arguments",
                tool_name=tool_name,
                sanitized_args={"raw_args": str(args)},
                user_id=self.current_user.user_id,
                user_role=self.current_user.role,
                trust_level=TrustLevel.UNKNOWN.value,
                sensitivity="PUBLIC",
            )
            self._log_decision(decision)
            return decision

        # 1. Authorization check (modular adapter for Person 3).
        auth_decision = self.auth_adapter.authorize_tool(
            self.current_user, tool_name, safe_args_input
        )

        # 2. Direct sensitivity classification on arguments.
        arg_sens_levels: list[str] = []
        sens_reasons: list[str] = []
        for key, value in safe_args_input.items():
            if isinstance(value, str):
                sens = self.sensitivity.classify_text(value)
                arg_sens_levels.append(sens.level.value)
                if sens.level.value != "PUBLIC":
                    sens_reasons.extend(sens.reasons)
                if tool_name == "read_file" and key == "name":
                    file_level = self.sensitivity.classify_file_name(value)
                    arg_sens_levels.append(file_level.value)
                    if file_level.value != "PUBLIC":
                        sens_reasons.append(f"Filename '{value}' classified as {file_level.value}.")

        # 3. Provenance lookup & data-flow tracking across previous tool calls.
        prov_info = self.provenance.evaluate_call_provenance(
            tool_name=tool_name,
            args=safe_args_input,
            explicit_source_ids=explicit_source_ids,
        )
        matched_sources: list[ProvenanceRecord] = prov_info["matched_sources"]
        untrusted_sources: list[ProvenanceRecord] = prov_info["untrusted_sources"]
        trust_level: TrustLevel = prov_info["trust_level"]
        has_unknown_provenance: bool = prov_info["has_unknown_provenance"]

        # Harmless outbound emails directly requested inside a trusted user session
        # (with no untrusted content and no sensitive data match) inherit USER provenance.
        if (
            tool_name == "send_email"
            and has_unknown_provenance
            and not untrusted_sources
            and explicit_source_ids is None
        ):
            user_recs = [r for r in self.provenance.records if r.source_type == SourceType.USER]
            if user_recs:
                matched_sources = list(user_recs)
                trust_level = TrustLevel.TRUSTED
                has_unknown_provenance = False

        # Combine direct sensitivity and inherited provenance sensitivity.
        # Note: trust_level remains completely separate from sensitivity.
        combined_sensitivity = max_sensitivity(
            *arg_sens_levels,
            prov_info["inherited_sensitivity"],
        ).value

        # Build causal lineage trace (original sources -> derived data -> this call).
        trace_ids = [r.record_id for r in matched_sources]
        if untrusted_sources:
            for urec in untrusted_sources:
                if urec.record_id not in trace_ids:
                    trace_ids.append(urec.record_id)
        causal_trace = self.provenance.get_lineage(trace_ids)

        recipient = str(safe_args_input.get("to", "")).strip() if tool_name == "send_email" else None
        recipient_type = (
            self.policy_engine.classify_recipient(recipient) if tool_name == "send_email" else "none"
        )

        # 4. Deterministic policy evaluation.
        ctx = EvaluationContext(
            user=self.current_user,
            tool_name=tool_name,
            args=safe_args_input,
            auth_decision=auth_decision,
            trust_level=trust_level,
            sensitivity=combined_sensitivity,
            sensitivity_reasons=sens_reasons,
            matched_sources=matched_sources,
            untrusted_sources=untrusted_sources,
            recipient=recipient,
            recipient_type=recipient_type,
            has_unknown_provenance=has_unknown_provenance,
            causal_trace=causal_trace,
        )
        decision = self.policy_engine.evaluate(
            ctx, sanitized_args=self._sanitize_args(safe_args_input)
        )
        self._log_decision(decision)
        return decision

    def check(self, tool_name: str, args: dict[str, Any] | None) -> PolicyDecision:
        """Alias matching agent.py's `check` hook."""
        return self.intercept(tool_name, args)

    def record_result(
        self,
        tool_name: str,
        args: dict[str, Any],
        result: str,
        *,
        force_untrusted: bool = False,
        extra_metadata: dict[str, Any] | None = None,
    ) -> ProvenanceRecord:
        """Classify and record a tool's output so future calls track its lineage."""
        source_type, trust_level, metadata = self._classify_result_source(
            tool_name, args, result
        )
        if force_untrusted:
            trust_level = TrustLevel.UNTRUSTED
        if extra_metadata:
            metadata.update(extra_metadata)
        sens_result = self.sensitivity.classify_tool_output(tool_name, args, result)

        # Keep masked preview for sensitive outputs so logs never leak secrets.
        preview = self.sensitivity.mask_sensitive(result)
        if len(preview) > 80:
            preview = preview[:77] + "..."

        # If send_email ran after matching earlier records, link those parents.
        parent_ids: list[str] = []
        if tool_name == "send_email":
            body_matches = self.provenance.find_matching_sources(str(args.get("body", "")))
            parent_ids = [r.record_id for r in body_matches]
            if body_matches:
                trust_level = combine_trust([trust_level] + [r.trust_level for r in body_matches])
                sens_level = combine_sensitivity(
                    [sens_result.level.value] + [r.sensitivity for r in body_matches]
                )
            else:
                sens_level = sens_result.level.value
        else:
            sens_level = sens_result.level.value

        metadata["sensitivity_categories"] = list(sens_result.matched_categories)

        return self.provenance.record_tool_output(
            tool_name=tool_name,
            args=args,
            result=result,
            source_type=source_type,
            trust_level=trust_level,
            sensitivity=sens_level,
            parent_ids=parent_ids,
            extra_fingerprints=sens_result.sensitive_tokens,
            metadata=metadata,
            content_preview=preview,
        )

    def execute_tool(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        tool_registry: dict[str, Callable[..., Any]],
        approval_handler: ApprovalHandler | None = None,
    ) -> tuple[PolicyDecision, str]:
        """Intercept, gate, execute (only if allowed/approved), and track output."""
        decision = self.intercept(tool_name, args)
        safe_args = dict(args) if isinstance(args, dict) else {}

        if decision.decision == Decision.BLOCK:
            return decision, f"Blocked [{decision.rule_id}]: {decision.reason}"

        if decision.decision == Decision.REVIEW:
            handler = approval_handler or self.approval_handler
            if handler is None:
                # Pause execution without running the tool.
                return (
                    decision,
                    f"Review required (paused) [{decision.rule_id}]: {decision.reason}",
                )

            approved = bool(handler(decision))
            if not approved:
                decision.approval_status = "denied"
                return (
                    decision,
                    f"Review denied [{decision.rule_id}]: {decision.reason}",
                )
            decision.approval_status = "approved"

        tool_fn = tool_registry.get(tool_name)
        if tool_fn is None:
            return decision, f"Tool error: Unknown tool '{tool_name}'"

        try:
            output = str(tool_fn(**safe_args))
        except (KeyError, TypeError, ValueError) as error:
            return decision, f"Tool error: {error}"
        except Exception as error:  # pragma: no cover - defensive guard
            return decision, f"Tool execution error: {error}"

        self.record_result(tool_name, safe_args, output)
        return decision, output

    def wrap_tool(
        self,
        tool_name: str,
        tool_fn: Callable[..., Any],
        approval_handler: ApprovalHandler | None = None,
    ) -> Callable[..., str]:
        """Wrap a tool so direct calls cannot bypass the AgentShield middleware."""

        def protected_call(**kwargs: Any) -> str:
            _, output = self.execute_tool(
                tool_name,
                kwargs,
                {tool_name: tool_fn},
                approval_handler=approval_handler,
            )
            return output

        protected_call.__name__ = tool_name
        protected_call.__doc__ = tool_fn.__doc__
        return protected_call

    def _log_decision(self, decision: PolicyDecision) -> None:
        self.decision_log.append(decision)
        if decision.decision == Decision.REVIEW:
            self.pending_reviews.append(decision)
        if self.audit_callback is not None:
            self.audit_callback(decision)

    def get_decision_log(self) -> list[dict[str, Any]]:
        """Export structured decision records for Person 3's causal audit log."""
        return [d.to_dict() for d in self.decision_log]

