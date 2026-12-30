"""AgentShield middleware package (Person 2 implementation)."""

from .auth_adapter import AuthAdapter, AuthDecision, MockAuthAdapter, UserContext
from .interceptor import AgentShieldInterceptor, cli_approval_handler
from .policy_engine import Decision, EvaluationContext, PolicyDecision, PolicyEngine
from .provenance import (
    ProvenanceRecord,
    ProvenanceTracker,
    SourceType,
    TrustLevel,
    combine_sensitivity,
    combine_trust,
)
from .sensitivity import SensitivityClassifier, SensitivityLevel, SensitivityResult

__all__ = [
    "AgentShieldInterceptor",
    "AuthAdapter",
    "AuthDecision",
    "Decision",
    "EvaluationContext",
    "MockAuthAdapter",
    "PolicyDecision",
    "PolicyEngine",
    "ProvenanceRecord",
    "ProvenanceTracker",
    "SensitivityClassifier",
    "SensitivityLevel",
    "SensitivityResult",
    "SourceType",
    "TrustLevel",
    "UserContext",
    "cli_approval_handler",
    "combine_sensitivity",
    "combine_trust",
]

