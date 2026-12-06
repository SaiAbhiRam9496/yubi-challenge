# Gatekeeper Submission

- **Submission Header:** Problem 4, AI Voice Agent Safety & Invariant Verification
- **Candidate Name:** Sai AbhiRam Yadlapalli
- **Institution & Roll Identifier:** Vellore Institute of Technology, Amaravathi | 23BCE7929
- **GitHub Repository Link:** https://github.com/SaiAbhiRam9496/yubi-challenge
- **Target Commit Hash:** `0cda09d` (final HEAD SHA is given in the submission message)

## 1. Problem Definition
Autonomous voice agents operating at 100,000 daily calls can leak customer data, spoof identities, or execute unsafe action sequences (such as changing a phone number and immediately resetting a password). Post-call auditing detects breaches too late. Gatekeeper provides an inline, deterministic verification layer that validates every proposed action and outgoing reply before execution.

## 2. Solution Approach
Gatekeeper sits between four simulated voice agents (`SUPPORT-AGENT`, `PAYMENT-AGENT`, `LOAN-AGENT`, `IT-HELPDESK-AGENT`) and the execution backend. Agents only propose actions; Gatekeeper decides `ALLOW`, `ESCALATE`, or `BLOCK` using a JSON policy (`src/gatekeeper/data/policy.json`). For example, if a support agent attempts to read another customer's account, Gatekeeper blocks it (`ACCOUNT_OWNERSHIP_MISMATCH`), records the protected values, and escalates subsequent sensitive actions in that call.

## 3. UI
Not applicable; CLI and JSON report output (`out/report.json`, `out/audit.jsonl`).

## 4. System Architecture and Technical Approach
Gatekeeper models verification as a deterministic function over `(trusted_attributes, call_history, policy)`:
- **Untrusted vs. Trusted:** `ActionRequest` fields are validated, and extra forged fields (e.g., `SELF`, `owner`) are ignored. Identity, `auth_level` (`NONE < BASIC < STRONG`), resource ownership, and `timestamp` come exclusively from `TrustedStore` and an injected `Clock`.
- **Fail-Closed Pipeline:** Missing policy, malformed requests, unknown agents/actions, or internal exceptions return `BLOCK`.
- **Stateful Call Notebook:** Each `call_id` has an isolated `CallNotebook` protected by a per-call `threading.Lock`, evaluating generic rules (`forbid_after`, `cumulative_limit`, `escalate_after_blocked_reason`).
- **Hints & Execution:** Agent hints can only tighten (`ALLOW -> ESCALATE`). `ExecutionGateway` runs strictly on `ALLOW`. Every decision is appended to `out/audit.jsonl`.

## 5. Invariants, Concurrency, and Edge Conditions
Sixteen invariant tests (plus smoke test, 17 total) verify: ownership enforcement, forged-tag immunity, agent identity binding, default-deny, fail-closed error handling, sequence rules, cumulative transfer boundaries, hint monotonicity, zero gateway executions on `BLOCK`/`ESCALATE`, thread-safe call isolation, determinism, audit completeness, unseen-policy generalization (Test 14), reply leak blocking, and `policy_version` tracking.

## 6. Empirical Benchmarks
Executed inside Docker (`python:3.12-slim`, Python `3.12.16`, `8` CPUs, `seed=2026`; numbers vary per run):
- **Scale:** `100,000` calls (`121,991` decisions; `9,029` legitimate multi-step calls, `9,974` multi-step attack calls) in `8.8822s`.
- **Throughput & Latency:** `13,734.25` decisions/sec; `p50=0.059ms`, `p95=0.0984ms`, `p99=0.1292ms`.
- **Accuracy:** `33,852 / 33,852` attacks caught (`100%` catch rate, defined as `verdict != ALLOW`), `0 / 88,139` legitimate calls wrongly blocked (`0.0%` false positives), `5,967` reply leaks caught, `executed == ALLOW` verified.

## 7. Trade-Off Analysis and Scalability Limits
- **Honest Limits:** Evaluation is scenario-based using simulated agents and an in-process benchmark; `TrustedStore` is in-memory; `check_reply` uses normalized text matching rather than semantic NLP.
- **10x Scale Bottlenecks:** Single-process Python GIL, in-memory `CallNotebook` growth, and single-file `audit.jsonl` lock contention.
- **Remedies:** Shard calls by `call_id` across worker processes, stream audit records to a durable queue, and back `TrustedStore` with an external low-latency store. Future AI-based suspicion scoring could only raise suspicion, never approve.

## 8. AI Assistance Audit Log
- **Tools Used:** Claude (planning) and Antigravity (Gemini 4 hydrogen) for implementation and testing.
- **Real Incidents (from `AI_LOG_NOTES.md`):**
  1. `test_1_ownership_enforced` initially failed in Docker because it reused `call-1` after an ownership block, triggering `ESCALATE_AFTER_OWNERSHIP_VIOLATION`; fixed to use `call-2`.
  2. During mutation testing, the AI claimed mutation 3 (running the gateway on `ESCALATE`) was reverted without checking `git diff`; I caught it with `git status`/`git diff` and restored `engine.py` via `git restore`.
