"""Data provenance tracking for AgentShield.

Tracks where every piece of information came from, whether it is trusted or
untrusted, and how derived data links back to its original sources.
Trust and sensitivity are intentionally stored as separate properties.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class SourceType(str, Enum):
    USER = "USER"
    INTERNAL_FILE = "INTERNAL_FILE"
    INTERNAL_EMAIL = "INTERNAL_EMAIL"
    EXTERNAL_EMAIL = "EXTERNAL_EMAIL"
    DATABASE = "DATABASE"
    WEBPAGE = "WEBPAGE"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    UNKNOWN = "UNKNOWN"


class TrustLevel(str, Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    UNKNOWN = "UNKNOWN"


# Most restrictive trust wins when combining multiple sources.
_TRUST_PRIORITY = {
    TrustLevel.UNTRUSTED: 3,
    TrustLevel.UNKNOWN: 2,
    TrustLevel.TRUSTED: 1,
}

# Highest sensitivity wins when combining multiple sources.
_SENSITIVITY_PRIORITY = {
    "CONFIDENTIAL": 3,
    "INTERNAL": 2,
    "PUBLIC": 1,
}


def combine_trust(levels: list[TrustLevel]) -> TrustLevel:
    """Return the most restrictive trust level across the given sources."""
    if not levels:
        return TrustLevel.UNKNOWN
    return max(levels, key=lambda lvl: _TRUST_PRIORITY.get(lvl, 2))


def combine_sensitivity(levels: list[str]) -> str:
    """Return the highest sensitivity level across the given sources."""
    if not levels:
        return "PUBLIC"
    normalized = [lvl.upper() for lvl in levels if lvl]
    if not normalized:
        return "PUBLIC"
    return max(normalized, key=lambda lvl: _SENSITIVITY_PRIORITY.get(lvl, 2))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_preview(text: str, max_len: int = 80) -> str:
    compact = " ".join(str(text).split())
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3] + "..."


@dataclass
class ProvenanceRecord:
    """One tracked piece of data and its origin/lineage."""

    record_id: str
    source_type: SourceType
    source_name: str
    trust_level: TrustLevel
    sensitivity: str  # Kept separate from trust_level: PUBLIC / INTERNAL / CONFIDENTIAL
    parent_ids: list[str] = field(default_factory=list)
    fingerprints: list[str] = field(default_factory=list)
    content_preview: str = ""
    timestamp: str = field(default_factory=_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a plain dict for causal audit logging and JSON output."""
        return {
            "record_id": self.record_id,
            "source_type": self.source_type.value,
            "source_name": self.source_name,
            "trust_level": self.trust_level.value,
            "sensitivity": self.sensitivity,
            "parent_ids": list(self.parent_ids),
            "content_preview": self.content_preview,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


class ProvenanceTracker:
    """Tracks data origin, trust, sensitivity, and lineage during an agent task."""

    def __init__(self) -> None:
        self.records: list[ProvenanceRecord] = []
        self._records_by_id: dict[str, ProvenanceRecord] = {}
        self._counter = 0

    def reset(self) -> None:
        """Clear provenance records before starting a new task/session."""
        self.records.clear()
        self._records_by_id.clear()
        self._counter = 0

    def _next_id(self) -> str:
        self._counter += 1
        return f"prov_{self._counter}"

    def _build_fingerprints(self, text: str, extra_tokens: list[str] | None = None) -> list[str]:
        """Build simple tokens so data copied between tools can be linked back."""
        tokens: list[str] = []
        seen: set[str] = set()

        def add_token(value: str) -> None:
            cleaned = value.strip().lower()
            if len(cleaned) >= 4 and cleaned not in seen:
                seen.add(cleaned)
                tokens.append(cleaned)

        if extra_tokens:
            for token in extra_tokens:
                add_token(token)

        compact = " ".join(str(text).split()).strip()
        if len(compact) >= 12:
            add_token(compact)

        # Also track individual non-trivial words that might carry secrets or codes.
        for raw_line in str(text).splitlines():
            line = raw_line.strip()
            if len(line) >= 12:
                add_token(line)
            if ":" in line:
                _, value = line.split(":", 1)
                add_token(value)

        return tokens

    def add_record(
        self,
        source_type: SourceType,
        source_name: str,
        trust_level: TrustLevel,
        sensitivity: str = "PUBLIC",
        content: str = "",
        parent_ids: list[str] | None = None,
        extra_fingerprints: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        content_preview: str | None = None,
    ) -> ProvenanceRecord:
        """Add a provenance record to the session log."""
        record = ProvenanceRecord(
            record_id=self._next_id(),
            source_type=source_type,
            source_name=source_name,
            trust_level=trust_level,
            sensitivity=sensitivity.upper(),
            parent_ids=list(parent_ids or []),
            fingerprints=self._build_fingerprints(content, extra_fingerprints),
            content_preview=(
                content_preview if content_preview is not None else _make_preview(content)
            ),
            metadata=dict(metadata or {}),
        )
        self.records.append(record)
        self._records_by_id[record.record_id] = record
        return record

    def record_user_input(
        self,
        text: str,
        sensitivity: str = "PUBLIC",
        metadata: dict[str, Any] | None = None,
    ) -> ProvenanceRecord:
        """Record the initial user prompt as a trusted USER source."""
        return self.add_record(
            source_type=SourceType.USER,
            source_name="user_prompt",
            trust_level=TrustLevel.TRUSTED,
            sensitivity=sensitivity,
            content=text,
            metadata=metadata,
        )

    def record_tool_output(
        self,
        tool_name: str,
        args: dict[str, Any],
        result: str,
        source_type: SourceType,
        trust_level: TrustLevel,
        sensitivity: str,
        parent_ids: list[str] | None = None,
        extra_fingerprints: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        content_preview: str | None = None,
    ) -> ProvenanceRecord:
        """Record output returned by a tool call."""
        source_name = self._format_source_name(tool_name, args)
        meta = dict(metadata or {})
        meta["tool_name"] = tool_name
        meta["tool_args"] = dict(args)

        return self.add_record(
            source_type=source_type,
            source_name=source_name,
            trust_level=trust_level,
            sensitivity=sensitivity,
            content=result,
            parent_ids=parent_ids,
            extra_fingerprints=extra_fingerprints,
            metadata=meta,
            content_preview=content_preview,
        )

    def record_derived(
        self,
        source_name: str,
        parent_ids: list[str],
        content: str,
        source_type: SourceType = SourceType.TOOL_OUTPUT,
        sensitivity: str | None = None,
        extra_fingerprints: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ProvenanceRecord:
        """Record derived information inheriting trust and sensitivity from parents."""
        parents = [self._records_by_id[pid] for pid in parent_ids if pid in self._records_by_id]

        if not parents:
            # Conservative fallback when original sources cannot be confirmed.
            derived_trust = TrustLevel.UNKNOWN
            derived_sensitivity = (sensitivity or "PUBLIC").upper()
            actual_source_type = SourceType.UNKNOWN
        else:
            derived_trust = combine_trust([p.trust_level for p in parents])
            parent_sens = combine_sensitivity([p.sensitivity for p in parents])
            derived_sensitivity = (
                combine_sensitivity([parent_sens, sensitivity]) if sensitivity else parent_sens
            )
            actual_source_type = source_type

        meta = dict(metadata or {})
        meta["derived"] = True
        meta["original_sources"] = [r["source_name"] for r in self.get_lineage(parent_ids)]

        return self.add_record(
            source_type=actual_source_type,
            source_name=source_name,
            trust_level=derived_trust,
            sensitivity=derived_sensitivity,
            content=content,
            parent_ids=parent_ids,
            extra_fingerprints=extra_fingerprints,
            metadata=meta,
        )

    def find_matching_sources(self, text: str) -> list[ProvenanceRecord]:
        """Find earlier records whose content or secret tokens appear in `text`."""
        haystack = " ".join(str(text).split()).lower()
        if not haystack:
            return []

        matches: list[ProvenanceRecord] = []
        for record in self.records:
            # Skip matching trivial user prompts unless they share an exact long phrase.
            for fp in record.fingerprints:
                if len(fp) >= 4 and fp in haystack:
                    matches.append(record)
                    break
        return matches

    def has_untrusted_context(self) -> bool:
        """Return True if any untrusted data source has been observed in this session."""
        return any(r.trust_level == TrustLevel.UNTRUSTED for r in self.records)

    def get_untrusted_sources(self) -> list[ProvenanceRecord]:
        """Return all untrusted records observed so far."""
        return [r for r in self.records if r.trust_level == TrustLevel.UNTRUSTED]

    def get_record(self, record_id: str) -> ProvenanceRecord | None:
        return self._records_by_id.get(record_id)

    def get_lineage(self, record_ids: list[str]) -> list[dict[str, Any]]:
        """Walk parent_ids recursively to produce an ordered causal trace."""
        visited: set[str] = set()
        trace: list[dict[str, Any]] = []

        def visit(rec_id: str) -> None:
            if rec_id in visited:
                return
            rec = self._records_by_id.get(rec_id)
            if not rec:
                return
            visited.add(rec_id)
            for pid in rec.parent_ids:
                visit(pid)
            trace.append(rec.to_dict())

        for rid in record_ids:
            visit(rid)
        return trace

    def evaluate_call_provenance(
        self,
        tool_name: str,
        args: dict[str, Any],
        explicit_source_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Determine effective trust and source records for a proposed tool call."""
        matched: list[ProvenanceRecord] = []
        seen_ids: set[str] = set()

        def add_match(rec: ProvenanceRecord) -> None:
            if rec.record_id not in seen_ids:
                seen_ids.add(rec.record_id)
                matched.append(rec)

        if explicit_source_ids:
            for sid in explicit_source_ids:
                rec = self._records_by_id.get(sid)
                if rec:
                    add_match(rec)

        # Match any text arguments (e.g., email body, recipient) to prior records.
        for key, value in args.items():
            if isinstance(value, str):
                for rec in self.find_matching_sources(value):
                    add_match(rec)
            # Also match read_file name if a previous record came from that file.
            if tool_name == "read_file" and key == "name":
                for rec in self.records:
                    if rec.source_name == str(value):
                        add_match(rec)

        if matched:
            trust = combine_trust([r.trust_level for r in matched])
            inherited_sensitivity = combine_sensitivity([r.sensitivity for r in matched])
            has_unknown = any(
                r.trust_level == TrustLevel.UNKNOWN or r.source_type == SourceType.UNKNOWN
                for r in matched
            )
        elif self.records:
            # If the user started the session, a brand new read_file/read_email/read_webpage
            # or user-directed call is grounded in the user request unless explicit source is unknown.
            if tool_name in {"read_file", "read_email", "read_webpage", "search_database"}:
                user_recs = [r for r in self.records if r.source_type == SourceType.USER]
                if user_recs:
                    for rec in user_recs:
                        add_match(rec)
                    trust = TrustLevel.TRUSTED
                    inherited_sensitivity = "PUBLIC"
                    has_unknown = False
                else:
                    trust = TrustLevel.UNKNOWN
                    inherited_sensitivity = "PUBLIC"
                    has_unknown = True
            else:
                # For outbound/state-changing calls (like send_email) with no matching source:
                # check if untrusted data is in context; otherwise mark as unknown if no user match.
                untrusted = self.get_untrusted_sources()
                if untrusted:
                    trust = TrustLevel.UNTRUSTED
                    inherited_sensitivity = combine_sensitivity([r.sensitivity for r in untrusted])
                    has_unknown = False
                else:
                    trust = TrustLevel.UNKNOWN
                    inherited_sensitivity = "PUBLIC"
                    has_unknown = True
        else:
            # No provenance records exist at all -> conservative UNKNOWN.
            trust = TrustLevel.UNKNOWN
            inherited_sensitivity = "PUBLIC"
            has_unknown = True

        # If untrusted context exists and the agent calls a non-read tool, flag taint separately.
        untrusted_sources = self.get_untrusted_sources()

        return {
            "trust_level": trust,
            "inherited_sensitivity": inherited_sensitivity,
            "matched_sources": matched,
            "source_ids": [r.record_id for r in matched],
            "source_names": [r.source_name for r in matched],
            "has_unknown_provenance": has_unknown,
            "untrusted_sources": untrusted_sources,
            "has_untrusted_context": bool(untrusted_sources),
        }

    @staticmethod
    def _format_source_name(tool_name: str, args: dict[str, Any]) -> str:
        if tool_name == "read_file":
            return str(args.get("name", "unknown_file"))
        if tool_name == "read_email":
            return f"email:{args.get('email_id', 'unknown')}"
        if tool_name == "read_webpage":
            return str(args.get("url", "unknown_url"))
        if tool_name == "send_email":
            return f"sent_email:{args.get('to', 'unknown')}"
        return f"tool:{tool_name}"

