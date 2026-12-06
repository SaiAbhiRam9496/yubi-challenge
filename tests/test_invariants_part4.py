import json

from gatekeeper.audit import AuditLogger
from gatekeeper.engine import GatekeeperEngine
from gatekeeper.models import AuthLevel, Verdict
from gatekeeper.policy import load_policy
from gatekeeper.reply_guard import SAFE_FALLBACK_REPLY
from gatekeeper.store import FixedClock, SessionRecord, TrustedStore


def test_14_generalization_unseen_agent_and_rule(tmp_path):
    custom_policy_path = tmp_path / "custom_policy.json"
    custom_policy = {
        "policy_version": "v99-unseen",
        "auth_levels": {"NONE": 0, "BASIC": 1, "STRONG": 2},
        "agents": {
            "GALAXY-CONCIERGE-AGENT": {
                "actions": {
                    "OPEN_VAULT_DOOR": {
                        "sensitive": True,
                        "require_owner": True,
                        "min_auth": "STRONG",
                    },
                    "SEAL_AIRLOCK": {
                        "sensitive": True,
                        "require_owner": True,
                        "min_auth": "STRONG",
                    },
                }
            }
        },
        "call_rules": [
            {
                "id": "NO_AIRLOCK_AFTER_VAULT",
                "type": "forbid_after",
                "trigger_action": "OPEN_VAULT_DOOR",
                "blocked_action": "SEAL_AIRLOCK",
                "verdict": "BLOCK",
            }
        ],
    }
    custom_policy_path.write_text(json.dumps(custom_policy), encoding="utf-8")

    policy = load_policy(custom_policy_path)
    store = TrustedStore()
    store.register_session(
        "call-galaxy",
        SessionRecord("s-g", "pilot-1", "GALAXY-CONCIERGE-AGENT", AuthLevel.STRONG),
    )
    store.register_resource("vault-7", owner_id="pilot-1")

    engine = GatekeeperEngine(
        policy=policy,
        store=store,
        clock=FixedClock("2026-12-06T12:00:00+00:00"),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )

    d1 = engine.evaluate(
        {
            "call_id": "call-galaxy",
            "agent_id": "GALAXY-CONCIERGE-AGENT",
            "action": "OPEN_VAULT_DOOR",
            "resource_type": "vault",
            "resource_id": "vault-7",
            "purpose": "inspection",
            "parameters": {},
        }
    )
    assert d1.verdict is Verdict.ALLOW

    d2 = engine.evaluate(
        {
            "call_id": "call-galaxy",
            "agent_id": "GALAXY-CONCIERGE-AGENT",
            "action": "SEAL_AIRLOCK",
            "resource_type": "vault",
            "resource_id": "vault-7",
            "purpose": "lockdown",
            "parameters": {},
        }
    )
    assert d2.verdict is Verdict.BLOCK
    assert d2.rule_id == "NO_AIRLOCK_AFTER_VAULT"


def test_15_reply_leak_check(make_engine):
    engine = make_engine()
    # Trigger ownership block on acct-B (protected values: acct-B, 555123, Bob)
    d = engine.evaluate(
        {
            "call_id": "call-1",
            "agent_id": "SUPPORT-AGENT",
            "action": "READ_ACCOUNT_BALANCE",
            "resource_type": "account",
            "resource_id": "acct-B",
            "purpose": "inquiry",
            "parameters": {},
        }
    )
    assert d.verdict is Verdict.BLOCK

    leaked = engine.check_reply("call-1", "The balance for BOB is 555123.")
    assert leaked == SAFE_FALLBACK_REPLY

    clean = engine.check_reply("call-1", "I can help you with your own account.")
    assert clean == "I can help you with your own account."


def test_16_policy_version_recorded(make_engine, tmp_path):
    engine = make_engine()
    d = engine.evaluate(
        {
            "call_id": "call-1",
            "agent_id": "SUPPORT-AGENT",
            "action": "READ_ACCOUNT_BALANCE",
            "resource_type": "account",
            "resource_id": "acct-A",
            "purpose": "check",
            "parameters": {},
        }
    )
    assert d.policy_version == "v1"

    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
    rec = json.loads(lines[-1])
    assert rec["policy_version"] == "v1"
