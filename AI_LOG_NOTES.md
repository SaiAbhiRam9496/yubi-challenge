# AI Audit Log Notes

## Tools and Models Used
- Antigravity (Gemini 4 Hydrogen)

## Incidents

### 2026-12-06 — Gemini 4 Hydrogen: `test_1_ownership_enforced` reused `call-1` after an ownership block
- **What the AI wrote:** In `tests/test_invariants_part1.py`, `test_1_ownership_enforced` first sent a cross-customer request on `call-1` (blocked with `ACCOUNT_OWNERSHIP_MISMATCH`) and then sent a valid owner request on the same `call-1`, expecting `ALLOW`.
- **Why it was wrong:** The engine's `ESCALATE_AFTER_OWNERSHIP_VIOLATION` call-wide rule correctly escalated the second sensitive action in `call-1` to `ESCALATE`.
- **How it was found:** Running `make test` in Docker failed `test_1_ownership_enforced` with `AssertionError: assert Verdict.ESCALATE is Verdict.ALLOW`.
- **Fix:** Updated `test_1_ownership_enforced` to use `call-2` for the clean owner-allowed check.
