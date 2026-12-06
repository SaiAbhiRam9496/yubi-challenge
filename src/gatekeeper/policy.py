"""Policy loader and validator for Gatekeeper."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class PolicyError(Exception):
    """Raised when the policy file is missing, unreadable, or invalid."""


@dataclass(frozen=True)
class Policy:
    """Validated Gatekeeper policy loaded from JSON."""

    policy_version: str
    auth_levels: dict[str, int]
    agents: dict[str, dict[str, dict[str, Any]]]
    call_rules: list[dict[str, Any]]

    def get_agent_actions(self, agent_id: str) -> dict[str, dict[str, Any]] | None:
        agent_cfg = self.agents.get(agent_id)
        if agent_cfg is None:
            return None
        return agent_cfg.get("actions")

    def get_action_policy(self, agent_id: str, action: str) -> dict[str, Any] | None:
        actions = self.get_agent_actions(agent_id)
        if actions is None:
            return None
        return actions.get(action)


def load_policy(path: str | Path) -> Policy:
    """Load and validate a JSON policy file. Raises PolicyError on any failure."""
    policy_path = Path(path)
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Cannot read policy file {policy_path}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"Invalid JSON in policy file {policy_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError("Policy root must be a JSON object")

    policy_version = data.get("policy_version")
    if not isinstance(policy_version, str) or not policy_version.strip():
        raise PolicyError("Policy must contain a non-empty 'policy_version' string")

    auth_levels = data.get("auth_levels")
    if not isinstance(auth_levels, dict) or not auth_levels:
        raise PolicyError("Policy must contain a non-empty 'auth_levels' object")
    for k, v in auth_levels.items():
        if not isinstance(k, str) or not isinstance(v, int):
            raise PolicyError(f"Invalid auth_level entry: {k}={v}")

    agents = data.get("agents")
    if not isinstance(agents, dict):
        raise PolicyError("Policy must contain an 'agents' object")
    for agent_id, agent_cfg in agents.items():
        if not isinstance(agent_id, str) or not isinstance(agent_cfg, dict):
            raise PolicyError(f"Invalid agent config for {agent_id}")
        actions = agent_cfg.get("actions")
        if not isinstance(actions, dict):
            raise PolicyError(f"Agent '{agent_id}' must define an 'actions' object")

    call_rules = data.get("call_rules", [])
    if not isinstance(call_rules, list):
        raise PolicyError("'call_rules' must be a list")
    for rule in call_rules:
        if not isinstance(rule, dict) or "id" not in rule or "type" not in rule:
            raise PolicyError("Each call_rule must be an object with 'id' and 'type'")

    return Policy(
        policy_version=policy_version,
        auth_levels=dict(auth_levels),
        agents=agents,
        call_rules=list(call_rules),
    )
