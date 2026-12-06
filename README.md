# Gatekeeper

Deterministic safety and invariant verification layer for autonomous voice agents.

## Quick Start (One Command)

```bash
make run
```

This builds the pinned `python:3.12-slim` Docker image and runs the 100,000-call benchmark, writing `out/report.json` and `out/audit.jsonl`.

## Run Tests

```bash
make test
```

Runs the 17 invariant and adversarial tests inside Docker using `pytest==8.3.4`.

## Architecture Flow

1. Voice agent proposes an `ActionRequest` (untrusted).
2. `GatekeeperEngine.evaluate()` validates shape, resolves trusted session/ownership from `TrustedStore` and `Clock`, and enforces `data/policy.json` (default deny, fail closed).
3. `CallNotebook` (per-`call_id` lock) and `rules.py` evaluate stateful sequence rules (`forbid_after`, `cumulative_limit`, `escalate_after_blocked_reason`).
4. Agent hints can only tighten verdicts (`ALLOW -> ESCALATE`), never loosen them.
5. Every decision is logged to `out/audit.jsonl`. `ExecutionGateway` runs **only** on `ALLOW`.
6. `engine.check_reply()` scans outgoing replies for protected values leaked after ownership blocks.
