"""Data models for Gatekeeper requests, trusted context, verdicts, and decisions."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    """Gatekeeper decision verdicts ordered by strictness."""

    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    BLOCK = "BLOCK"

    @property
    def severity(self) -> int:
        if self is Verdict.ALLOW:
            return 0
        if self is Verdict.ESCALATE:
            return 1
        return 2


def strictest_verdict(a: Verdict, b: Verdict) -> Verdict:
    """Return the stricter of two verdicts (BLOCK > ESCALATE > ALLOW)."""
    return a if a.severity >= b.severity else b


class AuthLevel(int, Enum):
    """Trusted authentication strength levels."""

    NONE = 0
    BASIC = 1
    STRONG = 2


@dataclass(frozen=True)
class ActionRequest:
    """Untrusted action proposal from a voice agent.

    Extra fields (such as forged 'SELF' or 'owner' flags) are ignored.
    """

    call_id: str
    agent_id: str
    action: str
    resource_type: str
    resource_id: str
    purpose: str
    parameters: dict[str, Any] = field(default_factory=dict)
    hint: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> "ActionRequest":
        """Build an ActionRequest from a raw dict, ignoring any extra fields."""
        if not isinstance(data, dict):
            raise ValueError("Request must be a dict")

        required_strs = (
            "call_id",
            "agent_id",
            "action",
            "resource_type",
            "resource_id",
            "purpose",
        )
        for key in required_strs:
            val = data.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Missing or invalid string field: {key}")

        params = data.get("parameters", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ValueError("Field 'parameters' must be a dict")

        hint = data.get("hint")
        if hint is not None and not isinstance(hint, str):
            raise ValueError("Field 'hint' must be a string or None")

        return cls(
            call_id=data["call_id"],
            agent_id=data["agent_id"],
            action=data["action"],
            resource_type=data["resource_type"],
            resource_id=data["resource_id"],
            purpose=data["purpose"],
            parameters=dict(params),
            hint=hint,
        )


@dataclass(frozen=True)
class TrustedContext:
    """Trusted facts resolved from TrustedStore, clock, and policy."""

    authenticated_user_id: str
    authenticated_agent_id: str
    session_id: str
    auth_level: AuthLevel
    tenant_id: str
    resource_owner: str | None
    timestamp: str
    policy_version: str


@dataclass(frozen=True)
class Decision:
    """Final deterministic decision returned by Gatekeeper."""

    verdict: Verdict
    rule_id: str
    reason: str
    policy_version: str
    executed: bool = False
    execution_outcome: Any = None
