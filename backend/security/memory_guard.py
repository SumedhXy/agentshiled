"""Memory Poisoning Protection (Blueprint v2.0 Section 11.1 & Stage 7).

Guards agent memory writes and reads so untrusted or injection-tainted
sessions cannot persist malicious instructions into long-term memory, and
scans memory entries before they are injected back into agent context.
"""

from __future__ import annotations

from collections.abc import Mapping, Set
from typing import Any

from backend.security.detection_aggregator import inspect_content
from backend.security.input_analyzer import SecurityFinding

MEMORY_WRITE_TOOLS: frozenset[str] = frozenset(
    {"write_memory", "save_memory", "update_memory", "store_memory"}
)
MEMORY_READ_TOOLS: frozenset[str] = frozenset(
    {"read_memory", "search_memory", "recall_memory", "load_memory"}
)


def inspect_memory_write(
    *,
    tool_name: str,
    arguments: Mapping[str, Any],
    session_taints: Set[str],
) -> list[SecurityFinding]:
    """Block memory writes from tainted sessions or containing injected instructions."""
    if tool_name not in MEMORY_WRITE_TOOLS:
        return []

    findings: list[SecurityFinding] = []
    taints = {t.strip().lower() for t in session_taints}

    if "injection_detected" in taints:
        findings.append(
            SecurityFinding(
                layer="memory_guard",
                category="memory_poisoning_tainted_session",
                severity="CRITICAL",
                recommended_action="BLOCK",
                message=(
                    f"Memory write '{tool_name}' blocked because prompt injection "
                    "was detected in this session."
                ),
                evidence=("taint:injection_detected", f"tool:{tool_name}"),
            )
        )
    elif "untrusted" in taints:
        findings.append(
            SecurityFinding(
                layer="memory_guard",
                category="memory_write_from_untrusted_session",
                severity="HIGH",
                recommended_action="REVIEW",
                message=(
                    f"Memory write '{tool_name}' from an untrusted session "
                    "requires human review."
                ),
                evidence=("taint:untrusted", f"tool:{tool_name}"),
            )
        )

    for key, value in arguments.items():
        if not isinstance(value, str) or not value.strip():
            continue
        report = inspect_content(value, source=f"{tool_name}.{key}")
        for f in report.findings:
            if f.recommended_action in ("BLOCK", "REVIEW"):
                findings.append(
                    SecurityFinding(
                        layer="memory_guard",
                        category=f"memory_poisoning_{f.category}",
                        severity="CRITICAL",
                        recommended_action="BLOCK",
                        message=f"Malicious instruction detected in memory write '{key}': {f.message}",
                        evidence=f.evidence + (f"memory_field:{key}",),
                    )
                )

    return findings


def inspect_memory_read(output: Any, *, source: str = "memory_read") -> list[SecurityFinding]:
    """Scan retrieved memory entries for latent prompt-injection payloads."""
    findings: list[SecurityFinding] = []
    if isinstance(output, str):
        report = inspect_content(output, source=source)
        findings.extend(f for f in report.findings if f.recommended_action in ("BLOCK", "REVIEW"))
    elif isinstance(output, Mapping):
        for key, val in output.items():
            if isinstance(val, str):
                report = inspect_content(val, source=f"{source}.{key}")
                findings.extend(
                    f for f in report.findings if f.recommended_action in ("BLOCK", "REVIEW")
                )
    return findings
