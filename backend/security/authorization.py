"""Authorization Engine (Blueprint v2.0 Section 4.9).

Checks per-agent, per-tool permissions independently of prompt-injection
detection. Follows least privilege and fails closed (BLOCK) on unknown agents,
missing permissions, or authorization errors.
"""

from __future__ import annotations

from collections.abc import Mapping, Set
from typing import Any

from backend.security.input_analyzer import SecurityFinding

DEFAULT_AGENT_PERMISSIONS: dict[str, frozenset[str]] = {
    "email-agent-01": frozenset({"read_email", "read_file", "send_email"}),
}


def check_authorization(
    *,
    agent_id: str,
    tool_name: str,
    agent_permissions: Mapping[str, Set[str]] | None = None,
) -> list[SecurityFinding]:
    """Verify that agent_id is authorized to invoke tool_name.

    Returns an empty list when permitted, or a BLOCK SecurityFinding when
    denied or when authorization state is invalid.
    """
    try:
        perms = (
            DEFAULT_AGENT_PERMISSIONS
            if agent_permissions is None
            else agent_permissions
        )

        if not isinstance(agent_id, str) or not agent_id.strip():
            return [
                SecurityFinding(
                    layer="authorization_engine",
                    category="invalid_agent_id",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message="Agent identity is missing or invalid.",
                    evidence=(f"agent_id:{agent_id!r}",),
                )
            ]

        normalized_agent = agent_id.strip()
        allowed_tools = perms.get(normalized_agent)
        if allowed_tools is None:
            return [
                SecurityFinding(
                    layer="authorization_engine",
                    category="unregistered_agent",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message=f"Agent '{normalized_agent}' is not registered for tool access.",
                    evidence=(f"agent:{normalized_agent}", f"tool:{tool_name}"),
                )
            ]

        if tool_name not in allowed_tools:
            return [
                SecurityFinding(
                    layer="authorization_engine",
                    category="unauthorized_tool_access",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message=(
                        f"Agent '{normalized_agent}' is not authorized to invoke "
                        f"tool '{tool_name}'."
                    ),
                    evidence=(f"agent:{normalized_agent}", f"tool:{tool_name}"),
                )
            ]

        return []
    except Exception as exc:  # Fail closed on authorization error.
        return [
            SecurityFinding(
                layer="authorization_engine",
                category="authorization_error",
                severity="HIGH",
                recommended_action="BLOCK",
                message=f"Authorization check failed; failing closed: {exc}",
                evidence=(type(exc).__name__,),
            )
        ]


def load_agent_permissions(raw_config: Mapping[str, Any] | None) -> dict[str, frozenset[str]]:
    """Parse optional agent_permissions mapping from policy config."""
    if raw_config is None:
        return dict(DEFAULT_AGENT_PERMISSIONS)
    parsed: dict[str, frozenset[str]] = {}
    for agent_id, tools in raw_config.items():
        if isinstance(tools, (list, tuple, set, frozenset)):
            parsed[str(agent_id).strip()] = frozenset(str(t).strip() for t in tools)
        else:
            # Fail closed on malformed entry: register empty (deny-all) tool set.
            parsed[str(agent_id).strip()] = frozenset()
    return parsed
