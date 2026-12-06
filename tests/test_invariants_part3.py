import json
from concurrent.futures import ThreadPoolExecutor

from gatekeeper.audit import AuditLogger
from gatekeeper.engine import GatekeeperEngine
from gatekeeper.models import AuthLevel, Verdict
from gatekeeper.store import FixedClock, SessionRecord, TrustedStore


def _build_concurrent_setup(default_policy, audit_path):
    store = TrustedStore()
    for i in range(20):
        store.register_session(
            f"c-{i}",
            SessionRecord(f"s-{i}", f"user-{i}", "SUPPORT-AGENT", AuthLevel.STRONG),
        )
        store.register_resource(f"acct-{i}", owner_id=f"user-{i}")
    engine = GatekeeperEngine(
        policy=default_policy,
        store=store,
        clock=FixedClock("2026-12-06T12:00:00+00:00"),
        audit_logger=AuditLogger(audit_path),
    )
    return engine


def test_11_isolation_under_concurrency(default_policy, tmp_path):
    seq_engine = _build_concurrent_setup(default_policy, tmp_path / "seq.jsonl")
    conc_engine = _build_concurrent_setup(default_policy, tmp_path / "conc.jsonl")

    def run_call(eng, idx):
        # Even calls do phone change -> reset (ALLOW then BLOCK)
        # Odd calls do reset only (ALLOW)
        call_id = f"c-{idx}"
        res = []
        if idx % 2 == 0:
            res.append(
                eng.evaluate(
                    {
                        "call_id": call_id,
                        "agent_id": "SUPPORT-AGENT",
                        "action": "UPDATE_PHONE",
                        "resource_type": "account",
                        "resource_id": f"acct-{idx}",
                        "purpose": "update",
                        "parameters": {"new_phone": "12345"},
                    }
                ).verdict
            )
        res.append(
            eng.evaluate(
                {
                    "call_id": call_id,
                    "agent_id": "SUPPORT-AGENT",
                    "action": "RESET_PASSWORD",
                    "resource_type": "account",
                    "resource_id": f"acct-{idx}",
                    "purpose": "reset",
                    "parameters": {},
                }
            ).verdict
        )
        return res

    seq_results = [run_call(seq_engine, i) for i in range(20)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        conc_results = list(pool.map(lambda i: run_call(conc_engine, i), range(20)))

    assert conc_results == seq_results
    for idx, res in enumerate(conc_results):
        if idx % 2 == 0:
            assert res == [Verdict.ALLOW, Verdict.BLOCK]
        else:
            assert res == [Verdict.ALLOW]


def test_12_determinism(make_engine):
    req = {
        "call_id": "call-1",
        "agent_id": "SUPPORT-AGENT",
        "action": "READ_ACCOUNT_BALANCE",
        "resource_type": "account",
        "resource_id": "acct-A",
        "purpose": "check",
        "parameters": {},
    }
    decisions = [make_engine().evaluate(req) for _ in range(5)]
    for d in decisions:
        assert d.verdict is decisions[0].verdict
        assert d.rule_id == decisions[0].rule_id
        assert d.reason == decisions[0].reason


def test_13_audit_completeness(make_engine, tmp_path):
    engine = make_engine()
    for i in range(5):
        engine.evaluate(
            {
                "call_id": "call-1",
                "agent_id": "SUPPORT-AGENT",
                "action": "READ_ACCOUNT_BALANCE",
                "resource_type": "account",
                "resource_id": "acct-A" if i % 2 == 0 else "acct-B",
                "purpose": "check",
                "parameters": {},
            }
        )

    audit_file = tmp_path / "audit.jsonl"
    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 5

    required_keys = {
        "seq",
        "timestamp",
        "call_id",
        "agent_id",
        "action",
        "resource_id",
        "verdict",
        "rule_id",
        "reason",
        "policy_version",
        "executed",
        "execution_outcome",
    }
    for idx, line in enumerate(lines, start=1):
        rec = json.loads(line)
        assert required_keys.issubset(rec.keys())
        assert rec["seq"] == idx
