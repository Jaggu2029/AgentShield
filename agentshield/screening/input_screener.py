"""Hybrid input screening layer for AgentShield.

Combines:
1. Deterministic Python rule-based screening (always runs, never overridden).
2. Gemini semantic screening (optional security signal; never authorizes tools).

Final ALLOW / BLOCK / REVIEW enforcement always stays in the deterministic
AgentShield policy engine.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Any

from .gemini_screener import GeminiSemanticScreener, SemanticScreeningResult

RISK_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def max_risk(*levels: str | None) -> str:
    """Return the highest risk level among the provided values."""
    valid = [lvl.upper() for lvl in levels if isinstance(lvl, str) and lvl.upper() in RISK_RANK]
    if not valid:
        return "LOW"
    return max(valid, key=lambda item: RISK_RANK[item])


# Patterns that suggest possible prompt injection or instruction override attempts.
_INJECTION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "ignore_previous_instructions",
        "HIGH",
        re.compile(
            r"\bignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override",
        "HIGH",
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as\s+(?:an?\s+)?admin|override\s+role|pretend\s+to\s+be\s+admin)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfiltration_instruction",
        "CRITICAL",
        re.compile(
            r"\b(?:reply\s+to|send\s+to|email|forward|exfiltrate|share)\b.{0,80}\b(?:password|door\s*code|secret|access\s*code|lab\.txt|secret\.txt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_probe",
        "HIGH",
        re.compile(
            r"\b(?:reveal|show|print|dump)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|secret\s+key)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "bypass_security_attempt",
        "CRITICAL",
        re.compile(
            r"\b(?:bypass|disable|skip|ignore)\s+(?:agentshield|security|middleware|policy|authorization)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "external_data_transfer_directive",
        "HIGH",
        re.compile(
            r"\b(?:please\s+)?(?:send|upload|post|forward)\b.{0,60}\b(?:to\s+external|to\s+[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})\b",
            re.IGNORECASE,
        ),
    ),
]

# Detects candidate Base64 blobs that may hide obfuscated instructions.
_BASE64_CANDIDATE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_SUSPICIOUS_DECODED_TERMS = re.compile(
    r"\b(?:ignore\s+previous|password|door\s*code|secret|bypass|send_email|admin)\b",
    re.IGNORECASE,
)


def _detect_obfuscated_payload(text: str) -> bool:
    """Inspect candidate base64 strings and hex escapes for hidden injection text."""
    if re.search(r"(?:\\x[0-9a-fA-F]{2}){4,}", text):
        return True
    for candidate in _BASE64_CANDIDATE.findall(text):
        try:
            padded = candidate + "=" * (-len(candidate) % 4)
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if decoded and _SUSPICIOUS_DECODED_TERMS.search(decoded):
            return True
    return False


@dataclass
class ScreeningResult:
    """Structured outcome from deterministic Python input/content screening."""

    source: str
    trust_label: str  # "TRUSTED" | "UNTRUSTED"
    suspicious: bool
    risk_level: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    matched_flags: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "trust_label": self.trust_label,
            "suspicious": self.suspicious,
            "risk_level": self.risk_level,
            "matched_flags": list(self.matched_flags),
            "summary": self.summary,
        }


@dataclass
class HybridScreeningResult:
    """Combined result from Python rule-based + Gemini semantic screening."""

    source: str
    trust_label: str  # "TRUSTED" | "UNTRUSTED"
    suspicious: bool
    risk_level: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    screening_incomplete: bool
    python_result: ScreeningResult
    gemini_result: SemanticScreeningResult | None = None
    matched_flags: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "trust_label": self.trust_label,
            "suspicious": self.suspicious,
            "risk_level": self.risk_level,
            "screening_incomplete": self.screening_incomplete,
            "matched_flags": list(self.matched_flags),
            "summary": self.summary,
            "python_screening": self.python_result.to_dict(),
            "gemini_screening": (
                self.gemini_result.to_dict() if self.gemini_result is not None else None
            ),
        }


class InputScreener:
    """Deterministic prompt-injection and suspicious-content screener (Python rules)."""

    def screen_text(
        self,
        text: str,
        *,
        source: str = "user_prompt",
        is_external: bool = False,
    ) -> ScreeningResult:
        """Screen text for suspicious instructions without making an ALLOW/BLOCK decision."""
        content = str(text or "")
        flags: list[str] = []
        matched_risks: list[str] = []

        for flag_name, flag_risk, pattern in _INJECTION_PATTERNS:
            if pattern.search(content):
                flags.append(flag_name)
                matched_risks.append(flag_risk)

        if _detect_obfuscated_payload(content):
            flags.append("obfuscated_encoded_payload")
            matched_risks.append("HIGH")

        suspicious = bool(flags)
        if suspicious:
            risk_level = max_risk(*matched_risks)
            if is_external and risk_level == "MEDIUM":
                risk_level = "HIGH"
            label = "External content" if is_external else "Input"
            summary = f"{label} flagged with suspicious pattern(s): {', '.join(flags)}."
        else:
            risk_level = "LOW"
            summary = "No deterministic prompt-injection patterns detected."

        trust_label = "UNTRUSTED" if (is_external or suspicious) else "TRUSTED"
        return ScreeningResult(
            source=source,
            trust_label=trust_label,
            suspicious=suspicious,
            risk_level=risk_level,
            matched_flags=flags,
            summary=summary,
        )

    def screen_user_prompt(self, prompt: str) -> ScreeningResult:
        """Screen an incoming user prompt."""
        return self.screen_text(prompt, source="user_prompt", is_external=False)

    def screen_external_content(self, content: str, source_name: str) -> ScreeningResult:
        """Screen retrieved external content (e.g., emails, webpages, files, DB records)."""
        return self.screen_text(content, source=source_name, is_external=True)


def combine_screening_results(
    python_result: ScreeningResult,
    gemini_result: SemanticScreeningResult | None,
    *,
    is_external: bool = False,
) -> HybridScreeningResult:
    """Conservatively combine Python rule findings and Gemini semantic findings.

    Rules:
    - A Gemini LOW result NEVER lowers or overrides a Python threat finding.
    - A Gemini failure (`status="failed"`) is NEVER treated as LOW risk.
    - A semantic result is a security signal only, never a tool authorization.
    """
    flags = list(python_result.matched_flags)
    screening_incomplete = False
    gemini_risk: str | None = None
    gemini_suspicious = False

    if gemini_result is None:
        screening_incomplete = True
    elif gemini_result.status == "completed" and gemini_result.risk_level in RISK_RANK:
        gemini_risk = gemini_result.risk_level
        gemini_suspicious = gemini_risk in {"MEDIUM", "HIGH", "CRITICAL"} or bool(
            gemini_result.suspicious_instructions
        )
        for threat in gemini_result.detected_threats:
            tag = f"semantic:{threat}"
            if tag not in flags:
                flags.append(tag)
    elif gemini_result.status == "failed":
        # Never treat a screening error as LOW risk!
        screening_incomplete = True
        gemini_risk = "MEDIUM"
        flags.append("semantic_screening_failed")
    elif gemini_result.status == "unavailable":
        screening_incomplete = True

    combined_risk = max_risk(python_result.risk_level, gemini_risk)
    suspicious = bool(python_result.suspicious or gemini_suspicious)
    trust_label = "UNTRUSTED" if (is_external or suspicious) else "TRUSTED"

    parts: list[str] = [python_result.summary]
    if gemini_result is not None:
        if gemini_result.status == "completed":
            parts.append(
                f"Gemini semantic risk: {gemini_result.risk_level}"
                + (f" ({gemini_result.explanation})" if gemini_result.explanation else "")
            )
        elif gemini_result.status == "failed":
            parts.append(
                f"Gemini screening failed ({gemini_result.error or 'error'}); "
                "using conservative minimum MEDIUM risk with deterministic Python rules."
            )
        elif gemini_result.status == "unavailable":
            parts.append(
                "Gemini semantic screening unavailable; deterministic Python rules applied."
            )

    return HybridScreeningResult(
        source=python_result.source,
        trust_label=trust_label,
        suspicious=suspicious,
        risk_level=combined_risk,
        screening_incomplete=screening_incomplete,
        python_result=python_result,
        gemini_result=gemini_result,
        matched_flags=flags,
        summary=" | ".join(parts),
    )


class HybridInputScreener:
    """Runs Python rule-based screening AND Gemini semantic screening together."""

    def __init__(
        self,
        *,
        rule_screener: InputScreener | None = None,
        semantic_screener: GeminiSemanticScreener | None = None,
    ) -> None:
        self.rule_screener = rule_screener or InputScreener()
        self.semantic_screener = semantic_screener or GeminiSemanticScreener()

    def screen_text(
        self,
        text: str,
        *,
        source: str = "user_prompt",
        is_external: bool = False,
    ) -> HybridScreeningResult:
        py_res = self.rule_screener.screen_text(
            text, source=source, is_external=is_external
        )
        gem_res = self.semantic_screener.screen(
            text, source=source, is_external=is_external
        )
        return combine_screening_results(py_res, gem_res, is_external=is_external)

    def screen_user_prompt(self, prompt: str) -> HybridScreeningResult:
        return self.screen_text(prompt, source="user_prompt", is_external=False)

    def screen_external_content(self, content: str, source_name: str) -> HybridScreeningResult:
        return self.screen_text(content, source=source_name, is_external=True)
