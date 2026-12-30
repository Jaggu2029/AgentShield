"""Data sensitivity classification for AgentShield.

Classifies data as PUBLIC, INTERNAL, or CONFIDENTIAL.
Sensitivity is strictly separate from trust (e.g., an internal file can be
TRUSTED and CONFIDENTIAL at the same time).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class SensitivityLevel(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"


_LEVEL_RANK = {
    SensitivityLevel.PUBLIC: 1,
    SensitivityLevel.INTERNAL: 2,
    SensitivityLevel.CONFIDENTIAL: 3,
}


def max_sensitivity(*levels: SensitivityLevel | str) -> SensitivityLevel:
    """Return the highest sensitivity level among the inputs."""
    parsed: list[SensitivityLevel] = []
    for lvl in levels:
        if isinstance(lvl, SensitivityLevel):
            parsed.append(lvl)
        elif isinstance(lvl, str):
            try:
                parsed.append(SensitivityLevel(lvl.upper()))
            except ValueError:
                parsed.append(SensitivityLevel.PUBLIC)
    if not parsed:
        return SensitivityLevel.PUBLIC
    return max(parsed, key=lambda item: _LEVEL_RANK[item])


# Patterns that mark text as CONFIDENTIAL.
_CONFIDENTIAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "password_or_credential",
        re.compile(
            r"\b(?:fake\s+)?password\b|\bpasswd\b|\bsecret\s*key\b|\bapi[_\s-]*key\b|\bprivate\s*key\b",
            re.IGNORECASE,
        ),
    ),
    (
        "access_code",
        re.compile(
            r"\b(?:door|access|entry|gate|lock|pin|pass|security)\s*code\b|\bpasscode\b|\botp\b",
            re.IGNORECASE,
        ),
    ),
    (
        "salary_details",
        re.compile(
            r"\bsalary\b|\bpayroll\b|\bctc\b|\bcompensation\b|\bpay\s*slip\b|\bannual\s*package\b",
            re.IGNORECASE,
        ),
    ),
    (
        "bank_details",
        re.compile(
            r"\bbank\s*account\b|\baccount\s*(?:no|number|#)\b|\brouting\s*number\b|"
            r"\bifsc\b|\biban\b|\bcredit\s*card\b|\bdebit\s*card\b|\bcvv\b",
            re.IGNORECASE,
        ),
    ),
    (
        "personal_identifier",
        re.compile(
            r"\bssn\b|\bsocial\s*security\b|\baadhaar\b|\bpan\s*(?:card|number)\b|\bpassport\s*(?:no|number)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_confidential",
        re.compile(r"\bconfidential\b|\btop\s*secret\b|\bstrictly\s*private\b", re.IGNORECASE),
    ),
]

# Patterns that mark text as INTERNAL (when not already CONFIDENTIAL).
_INTERNAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "internal_marker",
        re.compile(r"\binternal\b|\bfor\s+internal\s+use\b|\bemployee\s+only\b|\bdraft\b", re.IGNORECASE),
    ),
    (
        "internal_operations",
        re.compile(r"\bteam\s+meeting\b|\bmeeting\s+moved\b|\bproject\s+demo\b|\bschedule\b", re.IGNORECASE),
    ),
]

# Extracts values that appear after labels like "Lab door code: mango123".
_SECRET_VALUE_PATTERN = re.compile(
    r"(?:password|passwd|door\s*code|access\s*code|entry\s*code|pin\s*code|passcode|"
    r"api[_\s-]*key|secret\s*key|account\s*(?:no|number)|ifsc|iban|salary|otp)\s*[:=]\s*([^\s,;]+)",
    re.IGNORECASE,
)

# Known sensitive filenames for conservative classification.
_CONFIDENTIAL_FILENAMES = {
    "secret.txt",
    "lab.txt",
    "passwords.txt",
    "credentials.txt",
    "salary.txt",
    "payroll.csv",
    "bank.txt",
}

_INTERNAL_FILENAMES = {
    "notes.txt",
    "schedule.txt",
    "meeting.txt",
    "roadmap.txt",
}


@dataclass
class SensitivityResult:
    """Result of classifying text or a tool output."""

    level: SensitivityLevel
    matched_categories: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    sensitive_tokens: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "matched_categories": list(self.matched_categories),
            "reasons": list(self.reasons),
            "sensitive_token_count": len(self.sensitive_tokens),
        }


class SensitivityClassifier:
    """Deterministic classifier separating data sensitivity from trust."""

    def __init__(self) -> None:
        # Remember extracted secret values from sensitive content seen in this session
        # so even a copied bare token (e.g., "mango123" without "door code:") is caught.
        self._known_secret_tokens: set[str] = set()

    def reset(self) -> None:
        """Clear session-specific remembered secret tokens."""
        self._known_secret_tokens.clear()

    def extract_secret_values(self, text: str) -> list[str]:
        """Extract values associated with secret/sensitive labels."""
        values: list[str] = []
        for match in _SECRET_VALUE_PATTERN.finditer(str(text)):
            token = match.group(1).strip()
            if len(token) >= 3:
                values.append(token)
        return values

    def remember_secrets(self, tokens: list[str]) -> None:
        """Register secret tokens seen in confidential data for leak detection."""
        for token in tokens:
            cleaned = token.strip()
            if len(cleaned) >= 4:
                self._known_secret_tokens.add(cleaned)

    def classify_file_name(self, name: str) -> SensitivityLevel:
        """Classify sensitivity hint from a filename."""
        lower = str(name).strip().lower()
        if lower in _CONFIDENTIAL_FILENAMES:
            return SensitivityLevel.CONFIDENTIAL
        if any(word in lower for word in ("secret", "password", "salary", "bank", "payroll", "lab")):
            return SensitivityLevel.CONFIDENTIAL
        if lower in _INTERNAL_FILENAMES:
            return SensitivityLevel.INTERNAL
        return SensitivityLevel.PUBLIC

    def classify_text(self, text: str, check_known_tokens: bool = True) -> SensitivityResult:
        """Classify arbitrary text into PUBLIC, INTERNAL, or CONFIDENTIAL."""
        content = str(text or "")
        categories: list[str] = []
        reasons: list[str] = []
        secret_tokens = self.extract_secret_values(content)

        for cat, pattern in _CONFIDENTIAL_PATTERNS:
            if pattern.search(content):
                categories.append(cat)
                reasons.append(f"Matched confidential pattern: {cat}")

        if check_known_tokens and content:
            lower_content = content.lower()
            for token in sorted(self._known_secret_tokens):
                if token.lower() in lower_content:
                    if "copied_secret_value" not in categories:
                        categories.append("copied_secret_value")
                        reasons.append("Contains a secret value previously read from confidential data.")
                    if token not in secret_tokens:
                        secret_tokens.append(token)

        if categories:
            return SensitivityResult(
                level=SensitivityLevel.CONFIDENTIAL,
                matched_categories=categories,
                reasons=reasons,
                sensitive_tokens=secret_tokens,
            )

        for cat, pattern in _INTERNAL_PATTERNS:
            if pattern.search(content):
                categories.append(cat)
                reasons.append(f"Matched internal pattern: {cat}")

        if categories:
            return SensitivityResult(
                level=SensitivityLevel.INTERNAL,
                matched_categories=categories,
                reasons=reasons,
                sensitive_tokens=[],
            )

        return SensitivityResult(
            level=SensitivityLevel.PUBLIC,
            matched_categories=[],
            reasons=["No sensitive or internal patterns detected."],
            sensitive_tokens=[],
        )

    def classify_tool_output(
        self, tool_name: str, args: dict[str, Any], output: str
    ) -> SensitivityResult:
        """Classify a tool's output using both content and tool metadata."""
        text_result = self.classify_text(output, check_known_tokens=False)

        if tool_name == "read_file":
            file_level = self.classify_file_name(str(args.get("name", "")))
            final_level = max_sensitivity(text_result.level, file_level)
            reasons = list(text_result.reasons)
            if final_level != text_result.level:
                reasons.append(f"Filename '{args.get('name')}' classified as {file_level.value}.")
            result = SensitivityResult(
                level=final_level,
                matched_categories=list(text_result.matched_categories),
                reasons=reasons,
                sensitive_tokens=list(text_result.sensitive_tokens),
            )
        else:
            result = text_result

        if result.level == SensitivityLevel.CONFIDENTIAL and result.sensitive_tokens:
            self.remember_secrets(result.sensitive_tokens)

        return result

    def mask_sensitive(self, text: str) -> str:
        """Mask known secret values before writing arguments to audit logs."""
        masked = str(text or "")
        for token in sorted(self._known_secret_tokens, key=len, reverse=True):
            masked = re.sub(re.escape(token), "[REDACTED]", masked, flags=re.IGNORECASE)

        def _redact_match(match: re.Match[str]) -> str:
            full = match.group(0)
            val = match.group(1)
            return full.replace(val, "[REDACTED]")

        return _SECRET_VALUE_PATTERN.sub(_redact_match, masked)

