"""Tool Registry for AgentShield MCP Gateway (Blueprint v2.0 Stage 3).

Inspects every tool definition for poisoning before registration and only
exposes approved tools to external MCP clients.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from backend.security.input_analyzer import SecurityFinding
from backend.security.tool_inspector import inspect_tool_definition

ToolStatus = Literal["APPROVED", "BLOCKED"]


@dataclass(frozen=True)
class ToolRecord:
    """Registered MCP tool metadata and poisoning-inspection status."""

    name: str
    server_name: str
    description: str
    status: ToolStatus
    findings: tuple[SecurityFinding, ...] = field(default_factory=tuple)


class ToolRegistry:
    """Registry that gates MCP tool exposure on tool-poisoning inspection."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolRecord] = {}

    def register(
        self,
        *,
        name: str,
        server_name: str,
        description: str,
    ) -> ToolRecord:
        """Inspect and register a tool definition. Poisoned tools are marked BLOCKED."""
        inspection = inspect_tool_definition(tool_name=name, description=description)
        status: ToolStatus = "APPROVED" if inspection.safe else "BLOCKED"
        record = ToolRecord(
            name=name,
            server_name=server_name,
            description=description,
            status=status,
            findings=inspection.findings,
        )
        self._tools[name] = record
        return record

    def get(self, name: str) -> ToolRecord | None:
        return self._tools.get(name)

    def is_approved(self, name: str) -> bool:
        record = self._tools.get(name)
        return record is not None and record.status == "APPROVED"

    def list_approved(self) -> list[ToolRecord]:
        return [rec for rec in self._tools.values() if rec.status == "APPROVED"]

    def list_all(self) -> list[ToolRecord]:
        return list(self._tools.values())
