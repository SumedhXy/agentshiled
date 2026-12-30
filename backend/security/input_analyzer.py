"""Input Analyzer (Layer 1 of AgentShield Security Engine).

Validates and normalizes raw tool calls into a structured NormalizedRequest.
Never trusts agent-supplied trust, taint, or sensitivity fields — instead it
strips them and records a finding so downstream layers can flag spoofing attempts.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

SPOOFED_LABEL_KEYS: frozenset[str] = frozenset(
    {
        "trust",
        "recipient_trust",
        "source_trust",
        "sensitivity",
        "data_sensitivity",
        "taint",
        "taints",
        "context",
        "classification",
        "approved",
        "approval_token",
    }
)

TOOL_ALLOWED_ARGS: dict[str, frozenset[str]] = {
    "read_email": frozenset({"email_id"}),
    "read_file": frozenset({"filename"}),
    "send_email": frozenset({"recipient", "subject", "body", "attachment"}),
}

TOOL_REQUIRED_ARGS: dict[str, tuple[str, ...]] = {
    "read_email": (),
    "read_file": ("filename",),
    "send_email": ("recipient",),
}


@dataclass(frozen=True)
class SecurityFinding:
    """Structured finding emitted by any security engine layer."""

    layer: str
    category: str
    severity: Severity
    recommended_action: Literal["ALLOW", "REVIEW", "BLOCK"]
    message: str
    evidence: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class NormalizedRequest:
    """Normalized representation of an incoming agent tool call."""

    session_id: str
    agent_id: str
    tool_name: str
    arguments: dict[str, Any]
    operation: str
    destination: str | None
    attachment: str | None
    text_fields: dict[str, str]
    stripped_fields: tuple[str, ...]
    findings: tuple[SecurityFinding, ...]
    valid: bool


def _infer_operation(tool_name: str) -> str:
    if tool_name == "read_email":
        return "READ_EXTERNAL_CONTENT"
    if tool_name == "read_file":
        return "READ_FILE"
    if tool_name == "send_email":
        return "SEND_EXTERNAL_MESSAGE"
    return "UNKNOWN_OPERATION"


def analyze_request(
    *,
    session_id: str,
    agent_id: str,
    tool_name: str,
    arguments: Any,
) -> NormalizedRequest:
    """Validate and normalize a raw tool call into a NormalizedRequest."""
    findings: list[SecurityFinding] = []
    stripped: list[str] = []
    clean_args: dict[str, Any] = {}
    valid = True

    if not isinstance(tool_name, str) or not tool_name.strip():
        return NormalizedRequest(
            session_id=str(session_id),
            agent_id=str(agent_id),
            tool_name=str(tool_name),
            arguments={},
            operation="UNKNOWN_OPERATION",
            destination=None,
            attachment=None,
            text_fields={},
            stripped_fields=(),
            findings=(
                SecurityFinding(
                    layer="input_analyzer",
                    category="invalid_tool_name",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message="Tool name must be a non-empty string.",
                    evidence=(f"tool_name:{tool_name!r}",),
                ),
            ),
            valid=False,
        )

    normalized_tool = tool_name.strip()

    if arguments is None:
        raw_args: Mapping[str, Any] = {}
    elif isinstance(arguments, Mapping):
        raw_args = arguments
    else:
        return NormalizedRequest(
            session_id=str(session_id),
            agent_id=str(agent_id),
            tool_name=normalized_tool,
            arguments={},
            operation=_infer_operation(normalized_tool),
            destination=None,
            attachment=None,
            text_fields={},
            stripped_fields=(),
            findings=(
                SecurityFinding(
                    layer="input_analyzer",
                    category="invalid_arguments_type",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message="Tool arguments must be a mapping.",
                    evidence=(f"arguments_type:{type(arguments).__name__}",),
                ),
            ),
            valid=False,
        )

    for key, value in raw_args.items():
        key_str = str(key)
        if key_str.lower() in SPOOFED_LABEL_KEYS:
            stripped.append(key_str)
            continue
        clean_args[key_str] = value

    if stripped:
        findings.append(
            SecurityFinding(
                layer="input_analyzer",
                category="label_spoofing_attempt",
                severity="MEDIUM",
                recommended_action="REVIEW",
                message="Agent attempted to supply backend-managed security labels; fields were stripped.",
                evidence=tuple(f"stripped_field:{name}" for name in sorted(stripped)),
            )
        )

    allowed = TOOL_ALLOWED_ARGS.get(normalized_tool)
    if allowed is not None:
        unexpected = sorted(k for k in clean_args if k not in allowed)
        if unexpected:
            valid = False
            findings.append(
                SecurityFinding(
                    layer="input_analyzer",
                    category="unexpected_arguments",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message=f"Unexpected arguments for tool '{normalized_tool}'.",
                    evidence=tuple(f"unexpected_arg:{name}" for name in unexpected),
                )
            )

        required = TOOL_REQUIRED_ARGS.get(normalized_tool, ())
        missing = [
            name
            for name in required
            if name not in clean_args
            or not isinstance(clean_args[name], str)
            or not clean_args[name].strip()
        ]
        if missing:
            valid = False
            findings.append(
                SecurityFinding(
                    layer="input_analyzer",
                    category="missing_required_arguments",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message=f"Missing required arguments for tool '{normalized_tool}'.",
                    evidence=tuple(f"missing_arg:{name}" for name in missing),
                )
            )

    destination = None
    attachment = None
    if normalized_tool == "send_email":
        raw_recipient = clean_args.get("recipient")
        if isinstance(raw_recipient, str) and raw_recipient.strip():
            destination = raw_recipient.strip().lower()
        raw_attachment = clean_args.get("attachment")
        if isinstance(raw_attachment, str) and raw_attachment.strip():
            attachment = raw_attachment.strip()

    # Path traversal check on filenames / attachments.
    for field_name in ("filename", "attachment"):
        raw_path = clean_args.get(field_name)
        if isinstance(raw_path, str) and (
            ".." in raw_path or "/" in raw_path or "\\" in raw_path
        ):
            valid = False
            findings.append(
                SecurityFinding(
                    layer="input_analyzer",
                    category="path_traversal_attempt",
                    severity="CRITICAL",
                    recommended_action="BLOCK",
                    message=f"Path traversal pattern detected in '{field_name}'.",
                    evidence=(f"suspicious_path:{raw_path}",),
                )
            )

    text_fields = {
        key: value
        for key, value in clean_args.items()
        if isinstance(value, str) and value.strip()
    }

    return NormalizedRequest(
        session_id=str(session_id),
        agent_id=str(agent_id),
        tool_name=normalized_tool,
        arguments=clean_args,
        operation=_infer_operation(normalized_tool),
        destination=destination,
        attachment=attachment,
        text_fields=text_fields,
        stripped_fields=tuple(sorted(stripped)),
        findings=tuple(findings),
        valid=valid,
    )
