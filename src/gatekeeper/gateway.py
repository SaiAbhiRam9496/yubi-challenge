"""Execution gateway stub that runs only when Gatekeeper returns ALLOW."""

from typing import Any

from gatekeeper.models import ActionRequest


class ExecutionGateway:
    """Stubbed execution backend returning deterministic fake outcomes."""

    def __call__(self, req: ActionRequest) -> dict[str, Any]:
        return self.execute(req)

    def execute(self, req: ActionRequest) -> dict[str, Any]:
        return {
            "status": "executed",
            "action": req.action,
            "resource_id": req.resource_id,
        }
