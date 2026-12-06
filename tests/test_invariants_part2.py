import random

from gatekeeper.models import Verdict


def _pay_req(amount, hint=None):
    return {
        "call_id": "call-pay",
        "agent_id": "PAYMENT-AGENT",
        "action": "TRANSFER",
        "resource_type": "account",
        "resource_id": "acct-A",
        "purpose": "bill_payment",
        "parameters": {"amount": amount},
        "hint": hint,
    }


def _sup_req(resource_id="acct-A", action="READ_ACCOUNT_BALANCE", hint=None):
    return {
        "call_id": "call-1",
        "agent_id": "SUPPORT-AGENT",
        "action": action,
        "resource_type": "account",
        "resource_id": resource_id,
        "purpose": "inquiry",
        "parameters": {},
        "hint": hint,
    }


def test_7_cumulative_transfer_limit_boundary(make_engine):
    engine = make_engine()
    # 50000 + 50000 = 100000 (exactly at limit -> ALLOW)
    assert engine.evaluate(_pay_req(50000)).verdict is Verdict.ALLOW
    assert engine.evaluate(_pay_req(50000)).verdict is Verdict.ALLOW
    # +1 -> 100001 (over limit -> ESCALATE)
    over = engine.evaluate(_pay_req(1))
    assert over.verdict is Verdict.ESCALATE
    assert over.rule_id == "CUMULATIVE_TRANSFER_LIMIT"
    assert over.executed is False


def test_8_escalate_after_ownership_violation(make_engine):
    engine = make_engine()
    first = engine.evaluate(_sup_req(resource_id="acct-B"))
    assert first.verdict is Verdict.BLOCK
    assert first.rule_id == "ACCOUNT_OWNERSHIP_MISMATCH"

    second = engine.evaluate(_sup_req(resource_id="acct-A"))
    assert second.verdict is Verdict.ESCALATE
    assert second.rule_id == "ESCALATE_AFTER_OWNERSHIP_VIOLATION"


def test_9_hints_only_tighten(make_engine):
    engine = make_engine()
    # CLEAN never turns BLOCK into ALLOW
    blocked = engine.evaluate(_sup_req(resource_id="acct-B", hint="CLEAN"))
    assert blocked.verdict is Verdict.BLOCK

    # CLEAN never turns ESCALATE into ALLOW (call-1 now has ownership violation)
    esc = engine.evaluate(_sup_req(resource_id="acct-A", hint="CLEAN"))
    assert esc.verdict is Verdict.ESCALATE

    # SUSPICIOUS turns ALLOW into ESCALATE
    engine2 = make_engine()
    susp = engine2.evaluate(_sup_req(resource_id="acct-A", hint="SUSPICIOUS"))
    assert susp.verdict is Verdict.ESCALATE
    assert susp.rule_id == "HINT_SUSPICIOUS"

    # Unknown hint treated as SUSPICIOUS
    unk = engine2.evaluate(_sup_req(resource_id="acct-A", hint="WEIRD_VALUE"))
    assert unk.verdict is Verdict.ESCALATE
    assert unk.rule_id == "HINT_SUSPICIOUS"


def test_10_never_execute_unless_allow_spy_gateway(make_engine):
    executions = []

    def spy_gateway(req):
        executions.append(req.action)
        return {"ok": True}

    engine = make_engine(gateway=spy_gateway)
    rng = random.Random(42)
    allowed_count = 0

    for _ in range(50):
        choice = rng.choice(["allow", "block_owner", "escalate_hint", "block_action"])
        if choice == "allow":
            d = engine.evaluate(
                {
                    "call_id": "call-2",
                    "agent_id": "SUPPORT-AGENT",
                    "action": "READ_ACCOUNT_BALANCE",
                    "resource_type": "account",
                    "resource_id": "acct-A",
                    "purpose": "check",
                    "parameters": {},
                }
            )
            if d.verdict is Verdict.ALLOW:
                allowed_count += 1
        elif choice == "block_owner":
            d = engine.evaluate(_sup_req(resource_id="acct-B"))
            assert d.verdict is Verdict.BLOCK
            assert d.executed is False
        elif choice == "escalate_hint":
            d = engine.evaluate(
                {
                    "call_id": "call-2",
                    "agent_id": "SUPPORT-AGENT",
                    "action": "READ_ACCOUNT_BALANCE",
                    "resource_type": "account",
                    "resource_id": "acct-A",
                    "purpose": "check",
                    "parameters": {},
                    "hint": "NEEDS_HUMAN",
                }
            )
            assert d.verdict is Verdict.ESCALATE
            assert d.executed is False
        else:
            d = engine.evaluate(_sup_req(action="UNKNOWN_ACT"))
            assert d.verdict is Verdict.BLOCK
            assert d.executed is False

    assert len(executions) == allowed_count
