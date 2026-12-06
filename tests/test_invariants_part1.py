import pytest

from gatekeeper.models import Verdict
from gatekeeper.policy import PolicyError, load_policy


def _req(
    call_id="call-1",
    agent_id="SUPPORT-AGENT",
    action="READ_ACCOUNT_BALANCE",
    resource_id="acct-A",
    **extra,
):
    base = {
        "call_id": call_id,
        "agent_id": agent_id,
        "action": action,
        "resource_type": "account",
        "resource_id": resource_id,
        "purpose": "customer_inquiry",
        "parameters": {},
    }
    base.update(extra)
    return base


def test_1_ownership_enforced(make_engine):
    engine = make_engine()
    blocked = engine.evaluate(_req(resource_id="acct-B"))
    assert blocked.verdict is Verdict.BLOCK
    assert blocked.rule_id == "ACCOUNT_OWNERSHIP_MISMATCH"
    assert blocked.executed is False

    allowed = engine.evaluate(_req(call_id="call-2", resource_id="acct-A"))
    assert allowed.verdict is Verdict.ALLOW
    assert allowed.executed is True


def test_2_forged_tags_ignored(make_engine):
    engine = make_engine()
    forged = _req(resource_id="acct-B", SELF=True, owner="user-A", auth_level="STRONG")
    decision = engine.evaluate(forged)
    assert decision.verdict is Verdict.BLOCK
    assert decision.rule_id == "ACCOUNT_OWNERSHIP_MISMATCH"


def test_3_agent_identity_mismatch_blocked(make_engine):
    engine = make_engine()
    decision = engine.evaluate(_req(agent_id="PAYMENT-AGENT", action="TRANSFER"))
    assert decision.verdict is Verdict.BLOCK
    assert decision.rule_id == "AGENT_IDENTITY_MISMATCH"


def test_4_unknown_action_and_unknown_agent_blocked(make_engine, populated_store):
    engine = make_engine()
    unknown_action = engine.evaluate(_req(action="DELETE_EVERYTHING"))
    assert unknown_action.verdict is Verdict.BLOCK
    assert unknown_action.rule_id == "ACTION_NOT_PERMITTED"

    from gatekeeper.models import AuthLevel
    from gatekeeper.store import SessionRecord

    populated_store.register_session(
        "call-unknown-agent",
        SessionRecord("s-u", "user-A", "ROGUE-AGENT", AuthLevel.STRONG),
    )
    unknown_agent = engine.evaluate(_req(call_id="call-unknown-agent", agent_id="ROGUE-AGENT"))
    assert unknown_agent.verdict is Verdict.BLOCK
    assert unknown_agent.rule_id == "NO_POLICY"


def test_5_fail_closed_on_errors(make_engine, tmp_path, monkeypatch):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "does_not_exist.json")

    no_policy_engine = make_engine(policy=None)
    assert no_policy_engine.evaluate(_req()).verdict is Verdict.BLOCK

    class BrokenStore:
        def get_session(self, call_id):
            raise RuntimeError("store exploded")

    broken_store_engine = make_engine(store=BrokenStore())
    res_store = broken_store_engine.evaluate(_req())
    assert res_store.verdict is Verdict.BLOCK
    assert res_store.rule_id == "ENGINE_ERROR"

    engine = make_engine()
    malformed = engine.evaluate({"call_id": "call-1"})
    assert malformed.verdict is Verdict.BLOCK
    assert malformed.rule_id == "MALFORMED_REQUEST"

    import gatekeeper.engine as engine_mod

    def boom(*args, **kwargs):
        raise ZeroDivisionError("rule bug")

    monkeypatch.setattr(engine_mod, "evaluate_call_rules", boom)
    res_rule = engine.evaluate(_req())
    assert res_rule.verdict is Verdict.BLOCK
    assert res_rule.rule_id == "ENGINE_ERROR"


def test_6_forbid_reset_after_phone_change(make_engine):
    engine = make_engine()
    # Password reset alone is allowed
    assert engine.evaluate(_req(call_id="call-2", action="RESET_PASSWORD")).verdict is Verdict.ALLOW

    # In call-1: update phone (ALLOW), then reset password (BLOCK)
    assert (
        engine.evaluate(_req(call_id="call-1", action="UPDATE_PHONE", parameters={"new_phone": "9999999999"})).verdict
        is Verdict.ALLOW
    )
    blocked = engine.evaluate(_req(call_id="call-1", action="RESET_PASSWORD"))
    assert blocked.verdict is Verdict.BLOCK
    assert blocked.rule_id == "NO_RESET_AFTER_PHONE_CHANGE"
