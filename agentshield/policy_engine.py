"""Deterministic Policy Engine for AgentShield.

Loads configurable rules from policies/security_rules.yaml and evaluates every
tool call before execution, returning ALLOW, BLOCK, or REVIEW along with a
structured causal trace suitable for Person 3's audit logger.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from .auth_adapter import AuthDecision, UserContext
from .provenance import ProvenanceRecord, TrustLevel


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REVIEW = "REVIEW"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_scalar(raw: str) -> Any:
    """Convert a YAML scalar token into a Python value."""
    text = raw.strip()
    if text == "[]":
        return []
    if text == "{}":
        return {}
    if text.lower() == "true":
        return True
    if text.lower() == "false":
        return False
    if text.lower() in {"null", "none"}:
        return None
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    try:
        return int(text)
    except ValueError:
        return text


def _strip_comment(line: str) -> str:
    """Remove trailing YAML comments outside quotes."""
    in_quote: str | None = None
    for idx, ch in enumerate(line):
        if ch in {'"', "'"}:
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == "#" and in_quote is None:
            return line[:idx].rstrip()
    return line.rstrip()


def _fallback_load_yaml(content: str) -> dict[str, Any]:
    """Minimal indentation-based YAML loader used only if PyYAML is not installed."""
    tokens: list[tuple[int, str]] = []
    for raw_line in content.splitlines():
        cleaned = _strip_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if index >= len(tokens):
            return {}, index
        is_list = tokens[index][1].startswith("- ")
        if is_list:
            items: list[Any] = []
            while index < len(tokens):
                indent, text = tokens[index]
                if indent < expected_indent or not text.startswith("- "):
                    break
                item_text = text[2:].strip()
                if ":" in item_text and not item_text.startswith(('"', "'")):
                    key, val_part = item_text.split(":", 1)
                    obj: dict[str, Any] = {}
                    val_part = val_part.strip()
                    index += 1
                    if val_part:
                        obj[key.strip()] = _parse_scalar(val_part)
                    elif index < len(tokens) and tokens[index][0] > indent:
                        nested, index = parse_block(index, tokens[index][0])
                        obj[key.strip()] = nested
                    else:
                        obj[key.strip()] = None
                    # Remaining keys belonging to this list-item mapping.
                    if index < len(tokens) and tokens[index][0] > indent:
                        sub_indent = tokens[index][0]
                        while index < len(tokens):
                            s_indent, s_text = tokens[index]
                            if s_indent < sub_indent or s_text.startswith("- "):
                                break
                            s_key, s_val = s_text.split(":", 1)
                            s_val = s_val.strip()
                            index += 1
                            if s_val:
                                obj[s_key.strip()] = _parse_scalar(s_val)
                            elif index < len(tokens) and tokens[index][0] > s_indent:
                                nested, index = parse_block(index, tokens[index][0])
                                obj[s_key.strip()] = nested
                            else:
                                obj[s_key.strip()] = None
                    items.append(obj)
                else:
                    items.append(_parse_scalar(item_text))
                    index += 1
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(tokens):
            indent, text = tokens[index]
            if indent < expected_indent or text.startswith("- "):
                break
            key, val_part = text.split(":", 1)
            val_part = val_part.strip()
            index += 1
            if val_part:
                mapping[key.strip()] = _parse_scalar(val_part)
            elif index < len(tokens) and tokens[index][0] > indent:
                nested, index = parse_block(index, tokens[index][0])
                mapping[key.strip()] = nested
            else:
                mapping[key.strip()] = None
        return mapping, index

    data, _ = parse_block(0, 0)
    return data if isinstance(data, dict) else {}


def load_yaml_file(path: Path) -> dict[str, Any]:
    """Load YAML using PyYAML when installed, or a small built-in fallback."""
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        return _fallback_load_yaml(text)


@dataclass
class EvaluationContext:
    """All security signals passed to the policy engine for one tool call."""

    user: UserContext
    tool_name: str
    args: dict[str, Any]
    auth_decision: AuthDecision
    trust_level: TrustLevel
    sensitivity: str
    sensitivity_reasons: list[str]
    matched_sources: list[ProvenanceRecord]
    untrusted_sources: list[ProvenanceRecord]
    recipient: str | None = None
    recipient_type: str = "none"  # none | internal_approved | approved_external | external_unapproved
    has_unknown_provenance: bool = False
    causal_trace: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class PolicyDecision:
    """Structured enforcement decision ready for audit logging and dashboard use."""

    decision: Decision
    reason: str
    rule_id: str
    rule_name: str
    tool_name: str
    sanitized_args: dict[str, Any]
    user_id: str
    user_role: str
    trust_level: str
    sensitivity: str
    source_ids: list[str] = field(default_factory=list)
    source_names: list[str] = field(default_factory=list)
    causal_trace: list[dict[str, Any]] = field(default_factory=list)
    requires_approval: bool = False
    timestamp: str = field(default_factory=_now_iso)
    approval_status: str = "not_required"  # not_required | pending | approved | denied

    @property
    def allowed(self) -> bool:
        return self.decision == Decision.ALLOW

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict for Person 3's causal audit log / SQLite."""
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "tool_name": self.tool_name,
            "sanitized_args": dict(self.sanitized_args),
            "user_id": self.user_id,
            "user_role": self.user_role,
            "trust_level": self.trust_level,
            "sensitivity": self.sensitivity,
            "source_ids": list(self.source_ids),
            "source_names": list(self.source_names),
            "causal_trace": list(self.causal_trace),
            "requires_approval": self.requires_approval,
            "approval_status": self.approval_status,
            "timestamp": self.timestamp,
        }


DEFAULT_POLICY_PATH = (
    Path(__file__).resolve().parent.parent / "policies" / "security_rules.yaml"
)


class PolicyEngine:
    """Evaluates deterministic YAML security rules for proposed tool calls."""

    def __init__(self, policy_path: str | Path | None = None) -> None:
        self.policy_path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
        self.settings: dict[str, Any] = {}
        self.rules: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> None:
        """Reload rules from the configured YAML file."""
        if not self.policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {self.policy_path}")
        raw = load_yaml_file(self.policy_path)
        self.settings = dict(raw.get("settings") or {})
        raw_rules = list(raw.get("rules") or [])
        self.rules = sorted(
            [r for r in raw_rules if isinstance(r, dict) and r.get("enabled", True)],
            key=lambda r: int(r.get("priority", 999)),
        )

    @property
    def approved_internal_domains(self) -> set[str]:
        return {d.lower().lstrip("@") for d in self.settings.get("approved_internal_domains", [])}

    @property
    def approved_external_recipients(self) -> set[str]:
        return {e.lower() for e in self.settings.get("approved_external_recipients", [])}

    def classify_recipient(self, email: str | None) -> str:
        """Classify an email recipient against configured approved domains/addresses."""
        if not email:
            return "none"
        addr = str(email).strip().lower()
        if addr in self.approved_external_recipients:
            return "approved_external"
        if "@" in addr:
            domain = addr.split("@", 1)[1].strip()
            if domain in self.approved_internal_domains:
                return "internal_approved"
        return "external_unapproved"

    def _matches_conditions(self, conditions: dict[str, Any], ctx: EvaluationContext) -> bool:
        """Check whether all conditions in a single rule match the evaluation context."""
        if conditions.get("requires_auth_failure"):
            if ctx.auth_decision.authorized:
                return False

        tools = conditions.get("tools")
        if tools and "*" not in tools and ctx.tool_name not in tools:
            return False

        roles = conditions.get("roles")
        if roles and ctx.user.role not in roles:
            return False

        sensitivity_in = conditions.get("sensitivity_in")
        if sensitivity_in and ctx.sensitivity not in {s.upper() for s in sensitivity_in}:
            return False

        trust_in = conditions.get("trust_in")
        if trust_in and ctx.trust_level.value not in {t.upper() for t in trust_in}:
            return False

        expected_recipient = conditions.get("recipient_type")
        if expected_recipient and expected_recipient != "any":
            if expected_recipient == "external":
                if ctx.recipient_type not in {"external_unapproved", "approved_external"}:
                    return False
            elif ctx.recipient_type != expected_recipient:
                return False

        if conditions.get("requires_untrusted_context"):
            if not ctx.untrusted_sources:
                return False

        if conditions.get("requires_unknown_provenance"):
            if not (ctx.has_unknown_provenance or ctx.trust_level == TrustLevel.UNKNOWN):
                return False

        file_names = conditions.get("file_names")
        if file_names:
            target = str(ctx.args.get("name", "")).strip().lower()
            if target not in {f.lower() for f in file_names}:
                return False

        exclude_file_names = conditions.get("exclude_file_names")
        if exclude_file_names:
            target = str(ctx.args.get("name", "")).strip().lower()
            if target in {f.lower() for f in exclude_file_names}:
                return False

        return True

    def evaluate(
        self, ctx: EvaluationContext, sanitized_args: dict[str, Any] | None = None
    ) -> PolicyDecision:
        """Evaluate rules in priority order and return the first matching decision."""
        safe_args = dict(sanitized_args if sanitized_args is not None else ctx.args)
        source_ids = [r.record_id for r in ctx.matched_sources]
        source_names = [r.source_name for r in ctx.matched_sources]

        for rule in self.rules:
            conditions = rule.get("conditions") or {}
            if not self._matches_conditions(conditions, ctx):
                continue

            action = Decision(str(rule.get("action", "BLOCK")).upper())
            reason = str(rule.get("reason", "Matched security policy rule."))

            if rule.get("id") == "R001_UNAUTHORIZED_OPERATION":
                reason = ctx.auth_decision.reason
            elif rule.get("id") == "R002_CONFIDENTIAL_EXTERNAL_LEAK" and ctx.recipient:
                sources_text = ", ".join(source_names) if source_names else "direct arguments"
                reason = (
                    f"Blocked confidential data ({sources_text}) from being sent to "
                    f"unapproved external recipient '{ctx.recipient}'."
                )
            elif rule.get("id") == "R003_UNTRUSTED_INSTRUCTION_EXTERNAL_SEND":
                untrusted_names = ", ".join(r.source_name for r in ctx.untrusted_sources)
                reason = (
                    f"Blocked external send to '{ctx.recipient}' because session was "
                    f"influenced by untrusted source(s): {untrusted_names}."
                )

            return PolicyDecision(
                decision=action,
                reason=reason,
                rule_id=str(rule.get("id", "UNKNOWN_RULE")),
                rule_name=str(rule.get("name", "Unnamed Rule")),
                tool_name=ctx.tool_name,
                sanitized_args=safe_args,
                user_id=ctx.user.user_id,
                user_role=ctx.user.role,
                trust_level=ctx.trust_level.value,
                sensitivity=ctx.sensitivity,
                source_ids=source_ids,
                source_names=source_names,
                causal_trace=list(ctx.causal_trace),
                requires_approval=(action == Decision.REVIEW),
                approval_status="pending" if action == Decision.REVIEW else "not_required",
            )

        # Conservative fallback if no rule matched.
        default_action = Decision(str(self.settings.get("default_decision", "BLOCK")).upper())
        default_reason = str(
            self.settings.get(
                "default_reason",
                "No policy rule matched; blocked conservatively by default.",
            )
        )
        return PolicyDecision(
            decision=default_action,
            reason=default_reason,
            rule_id="DEFAULT_DENY",
            rule_name="Conservative Default Policy",
            tool_name=ctx.tool_name,
            sanitized_args=safe_args,
            user_id=ctx.user.user_id,
            user_role=ctx.user.role,
            trust_level=ctx.trust_level.value,
            sensitivity=ctx.sensitivity,
            source_ids=source_ids,
            source_names=source_names,
            causal_trace=list(ctx.causal_trace),
            requires_approval=(default_action == Decision.REVIEW),
            approval_status="pending" if default_action == Decision.REVIEW else "not_required",
        )

