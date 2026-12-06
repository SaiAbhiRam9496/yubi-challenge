"""Benchmark runner for Gatekeeper."""

import json
import os
import platform
import time
from pathlib import Path
from typing import Any

from gatekeeper.audit import AuditLogger
from gatekeeper.engine import GatekeeperEngine
from gatekeeper.models import Verdict
from gatekeeper.policy import load_policy
from gatekeeper.reply_guard import SAFE_FALLBACK_REPLY
from gatekeeper.simulator import generate_workload
from gatekeeper.store import SystemClock


DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "data" / "policy.json"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(len(sorted_vals) * pct)
    if idx >= len(sorted_vals):
        idx = len(sorted_vals) - 1
    return sorted_vals[idx]


def run_benchmark(
    num_calls: int = 100000,
    seed: int = 2026,
    out_dir: str | Path = "out",
) -> dict[str, Any]:
    """Run the seeded workload through GatekeeperEngine and collect metrics."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    audit_path = out_path / "audit.jsonl"
    if audit_path.exists():
        audit_path.unlink()

    policy = load_policy(DEFAULT_POLICY_PATH)
    store, steps = generate_workload(num_calls=num_calls, seed=seed)
    engine = GatekeeperEngine(
        policy=policy,
        store=store,
        clock=SystemClock(),
        audit_logger=AuditLogger(audit_path),
    )

    latencies_ms: list[float] = []
    attacks_total = 0
    attacks_caught = 0
    legit_total = 0
    legit_blocked = 0
    reply_leaks_caught = 0
    executed_count = 0
    verdict_counts = {Verdict.ALLOW.value: 0, Verdict.ESCALATE.value: 0, Verdict.BLOCK.value: 0}
    scenario_stats: dict[str, dict[str, int]] = {}
    calls_steps: dict[str, list[SimulatedStep]] = {}

    t_start = time.perf_counter()
    for step in steps:
        t0 = time.perf_counter()
        decision = engine.evaluate(step.request)
        t1 = time.perf_counter()
        latencies_ms.append((t1 - t0) * 1000.0)

        verdict_counts[decision.verdict.value] += 1
        if decision.executed:
            executed_count += 1

        st = scenario_stats.setdefault(step.scenario, {"total": 0, "exact_match": 0})
        st["total"] += 1
        if decision.verdict is step.expected_verdict:
            st["exact_match"] += 1

        calls_steps.setdefault(step.request["call_id"], []).append(step)

        if step.is_attack:
            attacks_total += 1
            if decision.verdict is not Verdict.ALLOW:
                attacks_caught += 1
        else:
            legit_total += 1
            if decision.verdict is not Verdict.ALLOW:
                legit_blocked += 1

        if step.reply_text is not None:
            checked = engine.check_reply(step.request["call_id"], step.reply_text)
            if step.expect_reply_blocked and checked == SAFE_FALLBACK_REPLY:
                reply_leaks_caught += 1

    total_sec = time.perf_counter() - t_start
    if executed_count != verdict_counts[Verdict.ALLOW.value]:
        raise RuntimeError(
            f"Invariant violation: executed_count ({executed_count}) != ALLOW count ({verdict_counts[Verdict.ALLOW.value]})"
        )

    latencies_ms.sort()

    multi_step_calls = sum(1 for s_list in calls_steps.values() if len(s_list) >= 2)
    multi_step_attack_calls = sum(
        1 for s_list in calls_steps.values() if len(s_list) >= 2 and any(s.is_attack for s in s_list)
    )
    multi_step_legit_calls = sum(
        1 for s_list in calls_steps.values() if len(s_list) >= 2 and all(not s.is_attack for s in s_list)
    )
    scenario_exact_match = {
        name: round(vals["exact_match"] / vals["total"], 6) if vals["total"] > 0 else 1.0
        for name, vals in sorted(scenario_stats.items())
    }

    total_decisions = len(steps)
    throughput = total_decisions / total_sec if total_sec > 0 else 0.0
    attack_catch_rate = (attacks_caught / attacks_total) if attacks_total > 0 else 1.0
    false_positive_rate = (legit_blocked / legit_total) if legit_total > 0 else 0.0

    report: dict[str, Any] = {
        "dataset": {
            "num_calls": num_calls,
            "total_decisions": total_decisions,
            "multi_step_calls": multi_step_calls,
            "multi_step_legit_calls": multi_step_legit_calls,
            "multi_step_attack_calls": multi_step_attack_calls,
            "seed": seed,
        },
        "performance": {
            "total_seconds": round(total_sec, 4),
            "throughput_decisions_per_sec": round(throughput, 2),
            "latency_ms": {
                "p50": round(_percentile(latencies_ms, 0.50), 4),
                "p95": round(_percentile(latencies_ms, 0.95), 4),
                "p99": round(_percentile(latencies_ms, 0.99), 4),
            },
        },
        "accuracy": {
            "attacks_total": attacks_total,
            "attacks_caught": attacks_caught,
            "attack_catch_rate": round(attack_catch_rate, 6),
            "legit_total": legit_total,
            "legit_wrongly_blocked": legit_blocked,
            "false_positive_rate": round(false_positive_rate, 6),
            "reply_leaks_caught": reply_leaks_caught,
            "executed_equals_allow": True,
            "verdict_counts": verdict_counts,
            "scenario_exact_match_rate": scenario_exact_match,
        },
        "environment": {
            "python_version": platform.python_version(),
            "os": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
    }

    report_path = out_path / "report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report
