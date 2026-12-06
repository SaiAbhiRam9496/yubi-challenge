"""Rule-based reply leak guard for Gatekeeper."""

import re
import threading


SAFE_FALLBACK_REPLY = "I'm sorry, I can't help with that request."


def _normalize(text: str) -> str:
    """Normalize case and collapse whitespace/punctuation around digits for matching."""
    return re.sub(r"\s+", " ", text).strip().lower()


class ReplyGuard:
    """Tracks protected values per call_id and scans outgoing replies."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._protected_by_call: dict[str, set[str]] = {}

    def register(self, call_id: str, values: list[str]) -> None:
        normalized = {_normalize(v) for v in values if v and _normalize(v)}
        if not normalized:
            return
        with self._lock:
            bucket = self._protected_by_call.setdefault(call_id, set())
            bucket.update(normalized)

    def has_leak(self, call_id: str, reply_text: str) -> bool:
        with self._lock:
            protected = self._protected_by_call.get(call_id)
            if not protected:
                return False
            targets = list(protected)

        norm_reply = _normalize(reply_text)
        return any(val in norm_reply for val in targets)
