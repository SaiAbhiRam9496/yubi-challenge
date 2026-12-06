"""Thread-safe append-only JSONL audit logger for Gatekeeper."""

import json
import threading
from pathlib import Path
from typing import Any

from gatekeeper.models import Decision


class AuditLogger:
    """Writes one JSONL record per decision, protected by a lock."""

    def __init__(self, path: str | Path = "out/audit.jsonl") -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0

    @property
    def path(self) -> Path:
        return self._path

    def log(
        self,
        timestamp: str,
        call_id: str,
        agent_id: str,
        action: str,
        resource_id: str,
        decision: Decision,
    ) -> dict[str, Any]:
        """Append a single decision record to the JSONL audit log."""
        with self._lock:
            self._seq += 1
            record: dict[str, Any] = {
                "seq": self._seq,
                "timestamp": timestamp,
                "call_id": call_id,
                "agent_id": agent_id,
                "action": action,
                "resource_id": resource_id,
                "verdict": decision.verdict.value,
                "rule_id": decision.rule_id,
                "reason": decision.reason,
                "policy_version": decision.policy_version,
                "executed": decision.executed,
                "execution_outcome": decision.execution_outcome,
            }
            with self._path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, separators=(",", ":")) + "\n")
            return record
