"""Tool Definition / Poisoning Inspector (Blueprint v2.0 Section 4.3 & 11.1).

Inspects tool names and descriptions before registration/exposure to detect
tool poisoning, hidden instructions, and cross-tool manipulation directives.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.security.detection_aggregator import inspect_content
from backend.security.input_analyzer import SecurityFinding


@dataclass(frozen=True)
class ToolInspectionResult:
    """Result of inspecting a tool definition for poisoning risks."""

    tool_name: str
    safe: bool
    findings: tuple[SecurityFinding, ...] = field(default_factory=tuple)


def inspect_tool_definition(
    *,
    tool_name: str,
    description: str,
) -> ToolInspectionResult:
    """Inspect a tool's name and description using the Detection Aggregator."""
    findings: list[SecurityFinding] = []

    for label, text in (("name", tool_name), ("description", description)):
        report = inspect_content(text, source=f"tool_definition.{label}:{tool_name}")
        for finding in report.findings:
            findings.append(
                SecurityFinding(
                    layer="tool_inspector",
                    category=f"tool_poisoning_{finding.category}",
                    severity=finding.severity,
                    recommended_action="BLOCK"
                    if finding.recommended_action in ("BLOCK", "REVIEW")
                    else "ALLOW",
                    message=f"Potential tool poisoning in '{tool_name}' {label}: {finding.message}",
                    evidence=finding.evidence,
                )
            )

    safe = all(f.recommended_action == "ALLOW" for f in findings)
    return ToolInspectionResult(
        tool_name=tool_name,
        safe=safe,
        findings=tuple(findings),
    )
