# AI Audit Log Notes

## Tools and Models Used
- Antigravity (Gemini 4 Hydrogen)

## Incidents

### 2026-12-06 — Gemini 4 Hydrogen: `test_1_ownership_enforced` reused `call-1` after an ownership block
- **What the AI wrote:** In `tests/test_invariants_part1.py`, `test_1_ownership_enforced` first sent a cross-customer request on `call-1` (blocked with `ACCOUNT_OWNERSHIP_MISMATCH`) and then sent a valid owner request on the same `call-1`, expecting `ALLOW`.
- **Why it was wrong:** The engine's `ESCALATE_AFTER_OWNERSHIP_VIOLATION` call-wide rule correctly escalated the second sensitive action in `call-1` to `ESCALATE`.
- **How it was found:** Running `make test` in Docker failed `test_1_ownership_enforced` with `AssertionError: assert Verdict.ESCALATE is Verdict.ALLOW`.
- **Fix:** Updated `test_1_ownership_enforced` to use `call-2` for the clean owner-allowed check.

### 2026-12-06 — Gemini 4 Hydrogen: Claimed mutation 3 was reverted without verifying `git diff`
- **What the AI wrote:** After testing mutation 3 (running the gateway on `ESCALATE` in `src/gatekeeper/engine.py`), the AI reported that `engine.py` was reverted cleanly, but `engine.py` still had the mutated condition.
- **Why it was wrong:** The AI did not run `git status` or `git diff` after the revert to prove the working tree was clean.
- **How it was found:** The user checked `git status` and `git diff` and caught the leftover mutation.
- **Fix:** Restored `src/gatekeeper/engine.py` with `git restore`, re-ran `make test` (17/17 passed), and will always verify reverts with `git diff`.
