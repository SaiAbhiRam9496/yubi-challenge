"""Per-call notebook with per-call locking for stateful sequence rules."""

import threading
from dataclasses import dataclass, field
from typing import Any

from gatekeeper.models import Verdict


@dataclass(frozen=True)
class NotebookEvent:
    """Single recorded decision event within a call."""

    action: str
    resource_id: str
    verdict: Verdict
    rule_id: str
    reason: str
    parameters: dict[str, Any] = field(default_factory=dict)


class CallNotebook:
    """Thread-safe event history for a single call_id."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self._events: list[NotebookEvent] = []

    def append(self, event: NotebookEvent) -> None:
        self._events.append(event)

    def events(self) -> list[NotebookEvent]:
        return list(self._events)


class NotebookStore:
    """Registry mapping call_id to its isolated CallNotebook."""

    def __init__(self) -> None:
        self._registry_lock = threading.Lock()
        self._notebooks: dict[str, CallNotebook] = {}

    def get_or_create(self, call_id: str) -> CallNotebook:
        with self._registry_lock:
            nb = self._notebooks.get(call_id)
            if nb is None:
                nb = CallNotebook()
                self._notebooks[call_id] = nb
            return nb
