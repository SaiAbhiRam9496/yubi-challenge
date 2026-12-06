from pathlib import Path

import pytest

from gatekeeper.audit import AuditLogger
from gatekeeper.engine import GatekeeperEngine
from gatekeeper.models import AuthLevel
from gatekeeper.policy import load_policy
from gatekeeper.store import FixedClock, SessionRecord, TrustedStore


POLICY_PATH = Path(__file__).resolve().parent.parent / "src" / "gatekeeper" / "data" / "policy.json"


@pytest.fixture
def default_policy():
    return load_policy(POLICY_PATH)


@pytest.fixture
def fixed_clock():
    return FixedClock("2026-12-06T11:30:00+00:00")


@pytest.fixture
def populated_store():
    store = TrustedStore()
    store.register_session(
        "call-1",
        SessionRecord(
            session_id="sess-1",
            authenticated_user_id="user-A",
            authenticated_agent_id="SUPPORT-AGENT",
            auth_level=AuthLevel.STRONG,
        ),
    )
    store.register_session(
        "call-2",
        SessionRecord(
            session_id="sess-2",
            authenticated_user_id="user-A",
            authenticated_agent_id="SUPPORT-AGENT",
            auth_level=AuthLevel.STRONG,
        ),
    )
    store.register_session(
        "call-pay",
        SessionRecord(
            session_id="sess-pay",
            authenticated_user_id="user-A",
            authenticated_agent_id="PAYMENT-AGENT",
            auth_level=AuthLevel.STRONG,
        ),
    )
    store.register_resource("acct-A", owner_id="user-A", protected_values=["987654", "Alice"])
    store.register_resource("acct-B", owner_id="user-B", protected_values=["555123", "Bob"])
    return store


@pytest.fixture
def make_engine(tmp_path, default_policy, populated_store, fixed_clock):
    def _factory(policy=default_policy, store=populated_store, gateway=None):
        audit_path = tmp_path / "audit.jsonl"
        return GatekeeperEngine(
            policy=policy,
            store=store,
            clock=fixed_clock,
            audit_logger=AuditLogger(audit_path),
            gateway=gateway,
        )

    return _factory
