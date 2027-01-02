"""Deterministic policy loader and decision evaluator for AgentShield.

Precedence: BLOCK > REVIEW > ALLOW.
Unknown tools, missing or invalid policies, and evaluation errors all BLOCK.
"""

from __future__ import annotations

from collections.abc import Mapping, Set
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from backend.security.labels import SENSITIVE_CLASSIFICATIONS, classify_file, classify_recipient

DecisionAction = Literal["ALLOW", "BLOCK", "REVIEW"]

VALID_ACTIONS: frozenset[str] = frozenset({"ALLOW", "BLOCK", "REVIEW"})
PRECEDENCE: dict[str, int] = {"ALLOW": 1, "REVIEW": 2, "BLOCK": 3}


class PolicyError(Exception):
    """Raised when policy configuration is missing or invalid."""


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys instead of overwriting."""


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


@dataclass(frozen=True)
class PolicyDecision:
    """Structured result returned by policy evaluation."""

    decision: DecisionAction
    reason: str
    matched_policies: tuple[str, ...] = field(default_factory=tuple)
    evidence: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Policy:
    """Parsed and validated representation of config/policies.yaml."""

    default: DecisionAction
    tools: dict[str, dict[str, Any]]
    files: dict[str, str]
    trusted_recipients: tuple[str, ...]
    rules: tuple[dict[str, Any], ...]


def _normalize_action(raw: Any, context: str) -> DecisionAction:
    if not isinstance(raw, str):
        raise PolicyError(f"Invalid action for {context}: {raw!r}")
    upper = raw.strip().upper()
    if upper not in VALID_ACTIONS:
        raise PolicyError(f"Unknown action '{raw}' for {context}")
    return upper  # type: ignore[return-value]


def load_policy(path: str | Path) -> Policy:
    """Load and validate a YAML policy file."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyError(f"Policy file not found: {policy_path}")

    try:
        data = yaml.load(policy_path.read_text(encoding="utf-8"), Loader=_UniqueKeySafeLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyError(f"Failed to read policy file {policy_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError("Policy file root must be a YAML mapping.")

    default_action = _normalize_action(data.get("default", "BLOCK"), "default")

    raw_tools = data.get("tools")
    if not isinstance(raw_tools, dict):
        raise PolicyError("Policy 'tools' section must be a mapping.")
    tools: dict[str, dict[str, Any]] = {}
    for tool_name, cfg in raw_tools.items():
        if not isinstance(cfg, dict):
            raise PolicyError(f"Tool config for '{tool_name}' must be a mapping.")
        _normalize_action(cfg.get("action"), f"tools.{tool_name}.action")
        if "adds_taint" in cfg and cfg["adds_taint"] is not None:
            if not isinstance(cfg["adds_taint"], str) or not cfg["adds_taint"].strip():
                raise PolicyError(f"tools.{tool_name}.adds_taint must be a non-empty string.")
        tools[str(tool_name)] = dict(cfg)

    raw_files = data.get("files", {})
    if not isinstance(raw_files, dict):
        raise PolicyError("Policy 'files' section must be a mapping.")
    files: dict[str, str] = {}
    for k, v in raw_files.items():
        if not isinstance(v, str) or not v.strip():
            raise PolicyError(f"File classification for '{k}' must be a non-empty string.")
        files[str(k)] = v.strip().upper()

    raw_trusted = data.get("trusted_recipients", [])
    if not isinstance(raw_trusted, list):
        raise PolicyError("Policy 'trusted_recipients' section must be a list.")
    trusted_recipients = tuple(str(addr) for addr in raw_trusted)

    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise PolicyError("Policy 'rules' section must be a list.")
    rules: list[dict[str, Any]] = []
    for idx, rule in enumerate(raw_rules):
        if not isinstance(rule, dict):
            raise PolicyError(f"Rule at index {idx} must be a mapping.")
        _normalize_action(rule.get("action"), f"rules[{idx}].action")
        if "recipient" in rule and rule["recipient"] is not None:
            if not isinstance(rule["recipient"], str) or rule["recipient"] not in ("trusted", "untrusted"):
                raise PolicyError(f"rules[{idx}].recipient must be 'trusted' or 'untrusted'.")
        rules.append(dict(rule))

    return Policy(
        default=default_action,
        tools=tools,
        files=files,
        trusted_recipients=trusted_recipients,
        rules=tuple(rules),
    )


def _pick_stronger(current: DecisionAction, candidate: DecisionAction) -> DecisionAction:
    return candidate if PRECEDENCE[candidate] > PRECEDENCE[current] else current


def _rule_label(rule: Mapping[str, Any], index: int) -> str:
    if isinstance(rule.get("name"), str) and rule["name"].strip():
        return rule["name"].strip()
    parts = [f"rule_{index}"]
    for key in ("tool", "recipient", "taint"):
        if key in rule:
            parts.append(f"{key}={rule[key]}")
    return ":".join(parts)


def evaluate_policy(
    policy: Policy | None,
    tool_name: str,
    arguments: Mapping[str, Any],
    session_taints: Set[str],
) -> PolicyDecision:
    """Evaluate a tool call against policy rules and backend-derived labels.

    Any missing policy, unknown tool, or unexpected evaluation error fails closed
    with BLOCK.
    """
    try:
        if policy is None:
            return PolicyDecision(
                decision="BLOCK",
                reason="Policy is missing; failing closed.",
                matched_policies=("missing_policy",),
                evidence=("policy_none",),
            )

        if not isinstance(tool_name, str) or tool_name not in policy.tools:
            return PolicyDecision(
                decision="BLOCK",
                reason=f"Unknown tool '{tool_name}'; blocked by default policy.",
                matched_policies=("default",),
                evidence=(f"unknown_tool:{tool_name}",),
            )

        tool_cfg = policy.tools[tool_name]
        decision: DecisionAction = _normalize_action(
            tool_cfg.get("action"), f"tools.{tool_name}.action"
        )
        matched: list[str] = [f"tool:{tool_name}"]
        evidence: list[str] = []

        normalized_taints = {t.strip().lower() for t in session_taints}
        recipient_trust: str | None = None

        if tool_name == "send_email":
            recipient_trust = classify_recipient(
                arguments.get("recipient"), policy.trusted_recipients
            )
            evidence.append(f"recipient:{recipient_trust}")

            attachment = arguments.get("attachment")
            if isinstance(attachment, str) and attachment.strip():
                sensitivity = classify_file(attachment, policy.files)
                evidence.append(f"attachment_sensitivity:{sensitivity}")
                if sensitivity in SENSITIVE_CLASSIFICATIONS:
                    normalized_taints.add("confidential")

        for taint in sorted(normalized_taints):
            evidence.append(f"taint:{taint}")

        for idx, rule in enumerate(policy.rules):
            if "tool" in rule and rule["tool"] != tool_name:
                continue

            if "recipient" in rule:
                expected_trust = str(rule["recipient"]).strip().lower()
                if recipient_trust is None or recipient_trust != expected_trust:
                    continue

            if "taint" in rule:
                required_taint = str(rule["taint"]).strip().lower()
                if required_taint not in normalized_taints:
                    continue

            rule_action = _normalize_action(rule.get("action"), f"rules[{idx}].action")
            matched.append(_rule_label(rule, idx))
            decision = _pick_stronger(decision, rule_action)

        if decision == "ALLOW":
            reason = f"Allowed by policy for tool '{tool_name}'."
        elif decision == "REVIEW":
            reason = f"Tool '{tool_name}' requires human review before execution."
        else:
            reason = f"Blocked by policy for tool '{tool_name}'."
            evidence.extend(["owasp:LLM03", "owasp:ASI02"])

        return PolicyDecision(
            decision=decision,
            reason=reason,
            matched_policies=tuple(matched),
            evidence=tuple(evidence),
        )
    except Exception as exc:  # Fail closed on any policy evaluation error.
        return PolicyDecision(
            decision="BLOCK",
            reason=f"Policy evaluation error; failing closed: {exc}",
            matched_policies=("evaluation_error",),
            evidence=(type(exc).__name__,),
        )

