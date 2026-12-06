"""In-memory TrustedStore and injectable Clock for Gatekeeper."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

from gatekeeper.models import AuthLevel


class Clock(Protocol):
    """Injectable clock interface for deterministic timestamps."""

    def now_iso(self) -> str:
        """Return current timestamp in ISO-8601 format."""
        ...


class SystemClock:
    """Real UTC system clock."""

    def now_iso(self) -> str:
        return datetime.now(timezone.utc).isoformat()


class FixedClock:
    """Deterministic clock for tests and benchmarks."""

    def __init__(self, timestamp: str = "2026-01-01T00:00:00+00:00") -> None:
        self._timestamp = timestamp

    def now_iso(self) -> str:
        return self._timestamp


@dataclass(frozen=True)
class SessionRecord:
    """Trusted session metadata for an active call."""

    session_id: str
    authenticated_user_id: str
    authenticated_agent_id: str
    auth_level: AuthLevel
    tenant_id: str = "default"


@dataclass(frozen=True)
class ResourceRecord:
    """Trusted resource ownership and protected values."""

    resource_id: str
    resource_type: str
    owner_id: str
    protected_values: list[str] = field(default_factory=list)


class TrustedStore:
    """In-memory store of trusted call sessions and resource ownership."""

    def __init__(self) -> None:
        self._sessions: dict[str, SessionRecord] = {}
        self._resources: dict[str, ResourceRecord] = {}

    def register_session(self, call_id: str, session: SessionRecord) -> None:
        self._sessions[call_id] = session

    def register_resource(
        self,
        resource_id: str,
        owner_id: str,
        resource_type: str = "account",
        protected_values: list[str] | None = None,
    ) -> None:
        self._resources[resource_id] = ResourceRecord(
            resource_id=resource_id,
            resource_type=resource_type,
            owner_id=owner_id,
            protected_values=list(protected_values or []),
        )

    def get_session(self, call_id: str) -> SessionRecord | None:
        return self._sessions.get(call_id)

    def get_resource_owner(self, resource_id: str) -> str | None:
        rec = self._resources.get(resource_id)
        return rec.owner_id if rec is not None else None

    def get_protected_values(self, resource_id: str) -> list[str]:
        rec = self._resources.get(resource_id)
        return list(rec.protected_values) if rec is not None else []
