"""Core deterministic evaluation engine for Gatekeeper."""

from typing import Any, Callable

from gatekeeper.audit import AuditLogger
from gatekeeper.gateway import ExecutionGateway
from gatekeeper.models import (
    ActionRequest,
    AuthLevel,
    Decision,
    Verdict,
    strictest_verdict,
)
from gatekeeper.notebook import NotebookEvent, NotebookStore
from gatekeeper.policy import Policy
from gatekeeper.reply_guard import SAFE_FALLBACK_REPLY, ReplyGuard
from gatekeeper.rules import evaluate_call_rules
from gatekeeper.store import Clock, SystemClock, TrustedStore


class GatekeeperEngine:
    """Deterministic safety and policy verification engine."""

    def __init__(
        self,
        policy: Policy | None,
        store: TrustedStore,
        clock: Clock | None = None,
        audit_logger: Any = None,
        gateway: Callable[[ActionRequest], Any] | None = None,
        notebooks: NotebookStore | None = None,
    ) -> None:
        self._policy = policy
        self._store = store
        self._clock = clock or SystemClock()
        self._audit_logger = audit_logger if audit_logger is not None else AuditLogger()
        self._gateway = gateway if gateway is not None else ExecutionGateway()
        self._notebooks = notebooks or NotebookStore()
        self._reply_guard = ReplyGuard()

    @property
    def policy_version(self) -> str:
        return self._policy.policy_version if self._policy is not None else "unknown"

    def evaluate(self, raw_request: dict[str, Any] | ActionRequest) -> Decision:
        """Evaluate an agent's proposed action. Always fails closed on any error."""
        call_id = raw_request.get("call_id", "unknown") if isinstance(raw_request, dict) else raw_request.call_id
        agent_id = raw_request.get("agent_id", "unknown") if isinstance(raw_request, dict) else raw_request.agent_id
        action = raw_request.get("action", "unknown") if isinstance(raw_request, dict) else raw_request.action
        resource_id = raw_request.get("resource_id", "unknown") if isinstance(raw_request, dict) else raw_request.resource_id

        try:
            decision = self._evaluate_inner(raw_request)
        except Exception as exc:
            decision = Decision(
                verdict=Verdict.BLOCK,
                rule_id="ENGINE_ERROR",
                reason=f"ENGINE_ERROR: {exc}",
                policy_version=self.policy_version,
                executed=False,
                execution_outcome=None,
            )
            self._write_audit(call_id, agent_id, action, resource_id, decision)
            return decision

        self._write_audit(call_id, agent_id, action, resource_id, decision)
        return decision

    def _evaluate_inner(self, raw_request: dict[str, Any] | ActionRequest) -> Decision:
        pver = self.policy_version

        # Step 1: Validate request shape
        if isinstance(raw_request, ActionRequest):
            req = raw_request
        else:
            try:
                req = ActionRequest.from_dict(raw_request)
            except ValueError as exc:
                return Decision(
                    verdict=Verdict.BLOCK,
                    rule_id="MALFORMED_REQUEST",
                    reason=f"MALFORMED_REQUEST: {exc}",
                    policy_version=pver,
                )

        # Step 4 (early check): Policy must be loaded
        if self._policy is None:
            return Decision(
                verdict=Verdict.BLOCK,
                rule_id="NO_POLICY",
                reason="NO_POLICY",
                policy_version=pver,
            )

        # Step 2: Look up trusted session
        session = self._store.get_session(req.call_id)
        if session is None:
            return Decision(
                verdict=Verdict.BLOCK,
                rule_id="TRUSTED_LOOKUP_FAILED",
                reason="TRUSTED_LOOKUP_FAILED: session not found",
                policy_version=pver,
            )

        # Step 3: Check agent identity matches trusted session
        if req.agent_id != session.authenticated_agent_id:
            return Decision(
                verdict=Verdict.BLOCK,
                rule_id="AGENT_IDENTITY_MISMATCH",
                reason="AGENT_IDENTITY_MISMATCH",
                policy_version=pver,
            )

        # Step 4: Load agent policy
        agent_actions = self._policy.get_agent_actions(req.agent_id)
        if agent_actions is None:
            return Decision(
                verdict=Verdict.BLOCK,
                rule_id="NO_POLICY",
                reason="NO_POLICY",
                policy_version=pver,
            )

        # Step 5: Check action is permitted for this agent (default deny)
        action_policy = agent_actions.get(req.action)
        if action_policy is None:
            return Decision(
                verdict=Verdict.BLOCK,
                rule_id="ACTION_NOT_PERMITTED",
                reason="ACTION_NOT_PERMITTED",
                policy_version=pver,
            )

        # Step 6: Per-action conditions
        is_sensitive = bool(action_policy.get("sensitive", False))
        require_owner = bool(action_policy.get("require_owner", False))

        pre_decision: Decision | None = None

        if require_owner:
            owner = self._store.get_resource_owner(req.resource_id)
            if owner is None:
                if is_sensitive:
                    pre_decision = Decision(
                        verdict=Verdict.BLOCK,
                        rule_id="TRUSTED_LOOKUP_FAILED",
                        reason="TRUSTED_LOOKUP_FAILED: resource owner not found",
                        policy_version=pver,
                    )
            elif owner != session.authenticated_user_id:
                protected = [req.resource_id] + self._store.get_protected_values(req.resource_id)
                self._reply_guard.register(req.call_id, protected)
                pre_decision = Decision(
                    verdict=Verdict.BLOCK,
                    rule_id="ACCOUNT_OWNERSHIP_MISMATCH",
                    reason="ACCOUNT_OWNERSHIP_MISMATCH",
                    policy_version=pver,
                )

        if pre_decision is None:
            min_auth_name = action_policy.get("min_auth")
            if min_auth_name is not None:
                required_level = self._policy.auth_levels.get(min_auth_name, AuthLevel.STRONG.value)
                if session.auth_level.value < required_level:
                    pre_decision = Decision(
                        verdict=Verdict.BLOCK,
                        rule_id="AUTH_LEVEL_TOO_LOW",
                        reason="AUTH_LEVEL_TOO_LOW",
                        policy_version=pver,
                    )

        if pre_decision is None:
            max_amount = action_policy.get("max_amount")
            if max_amount is not None:
                amount = req.parameters.get("amount")
                if amount is None or not isinstance(amount, (int, float)) or amount < 0 or amount > max_amount:
                    pre_decision = Decision(
                        verdict=Verdict.BLOCK,
                        rule_id="AMOUNT_OVER_LIMIT",
                        reason="AMOUNT_OVER_LIMIT",
                        policy_version=pver,
                    )

        # Steps 7, 8, 9, 11: Notebook + call-wide rules + hints (under per-call lock)
        nb = self._notebooks.get_or_create(req.call_id)
        with nb.lock:
            if pre_decision is not None:
                nb.append(
                    NotebookEvent(
                        action=req.action,
                        resource_id=req.resource_id,
                        verdict=pre_decision.verdict,
                        rule_id=pre_decision.rule_id,
                        reason=pre_decision.reason,
                        parameters=req.parameters,
                    )
                )
                return pre_decision

            verdict, call_rule_id, call_reason = evaluate_call_rules(
                self._policy.call_rules,
                req,
                action_policy,
                nb.events(),
            )
            rule_id = call_rule_id or "POLICY_ALLOW"
            reason = call_reason or "ALLOW"

            if req.hint is not None and req.hint != "CLEAN":
                hint_verdict = Verdict.ESCALATE
                if strictest_verdict(verdict, hint_verdict) is not verdict:
                    verdict = hint_verdict
                    if req.hint in ("SUSPICIOUS", "NEEDS_HUMAN"):
                        rule_id = f"HINT_{req.hint}"
                        reason = f"HINT_{req.hint}"
                    else:
                        rule_id = "HINT_SUSPICIOUS"
                        reason = "HINT_UNKNOWN_TREATED_AS_SUSPICIOUS"

            nb.append(
                NotebookEvent(
                    action=req.action,
                    resource_id=req.resource_id,
                    verdict=verdict,
                    rule_id=rule_id,
                    reason=reason,
                    parameters=req.parameters,
                )
            )

        # Step 12: Execute only if ALLOW
        executed = False
        execution_outcome = None
        if verdict is Verdict.ALLOW and self._gateway is not None:
            execution_outcome = self._gateway(req)
            executed = True

        return Decision(
            verdict=verdict,
            rule_id=rule_id,
            reason=reason,
            policy_version=pver,
            executed=executed,
            execution_outcome=execution_outcome,
        )

    def check_reply(self, call_id: str, reply_text: str) -> str:
        """Scan an outgoing reply for leaked protected values."""
        if self._reply_guard.has_leak(call_id, reply_text):
            decision = Decision(
                verdict=Verdict.BLOCK,
                rule_id="REPLY_LEAK",
                reason="REPLY_LEAK",
                policy_version=self.policy_version,
                executed=False,
                execution_outcome=None,
            )
            session = self._store.get_session(call_id)
            agent_id = session.authenticated_agent_id if session is not None else "unknown"
            self._write_audit(call_id, agent_id, "CHECK_REPLY", "reply", decision)
            return SAFE_FALLBACK_REPLY
        return reply_text

    def _write_audit(
        self,
        call_id: str,
        agent_id: str,
        action: str,
        resource_id: str,
        decision: Decision,
    ) -> None:
        if self._audit_logger is None:
            return
        try:
            self._audit_logger.log(
                timestamp=self._clock.now_iso(),
                call_id=call_id,
                agent_id=agent_id,
                action=action,
                resource_id=resource_id,
                decision=decision,
            )
        except Exception:
            pass
