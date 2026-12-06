"""Generic, data-driven call-wide rule evaluators."""

from typing import Any

from gatekeeper.models import ActionRequest, Verdict, strictest_verdict
from gatekeeper.notebook import NotebookEvent


def evaluate_call_rules(
    rules: list[dict[str, Any]],
    req: ActionRequest,
    action_policy: dict[str, Any],
    events: list[NotebookEvent],
) -> tuple[Verdict, str | None, str | None]:
    """Evaluate all call-wide rules against the current request and call history.

    Returns (strictest_verdict, deciding_rule_id, deciding_reason).
    """
    best_verdict = Verdict.ALLOW
    best_rule_id: str | None = None
    best_reason: str | None = None

    for rule in rules:
        rule_id = rule["id"]
        rule_type = rule["type"]
        triggered = False
        rule_verdict = Verdict(rule.get("verdict", "BLOCK"))

        if rule_type == "forbid_after":
            if req.action == rule["blocked_action"]:
                trigger = rule["trigger_action"]
                if any(e.verdict is Verdict.ALLOW and e.action == trigger for e in events):
                    triggered = True

        elif rule_type == "cumulative_limit":
            if req.action == rule["action"]:
                field = rule["field"]
                prior_sum = sum(
                    float(e.parameters.get(field, 0))
                    for e in events
                    if e.verdict is Verdict.ALLOW and e.action == rule["action"]
                )
                current_val = float(req.parameters.get(field, 0))
                if prior_sum + current_val > float(rule["max"]):
                    triggered = True

        elif rule_type == "escalate_after_blocked_reason":
            applies_to = rule.get("applies_to")
            is_sensitive = bool(action_policy.get("sensitive", False))
            if applies_to != "sensitive" or is_sensitive:
                target_reason = rule["reason"]
                if any(
                    e.verdict is Verdict.BLOCK and (e.rule_id == target_reason or e.reason == target_reason)
                    for e in events
                ):
                    triggered = True

        else:
            # Fail closed on unknown rule type
            return Verdict.BLOCK, rule_id, f"UNKNOWN_RULE_TYPE: {rule_type}"

        if triggered:
            if strictest_verdict(best_verdict, rule_verdict) is not best_verdict:
                best_verdict = rule_verdict
                best_rule_id = rule_id
                best_reason = rule_id

    return best_verdict, best_rule_id, best_reason
