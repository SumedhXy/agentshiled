"""Contextual Detector (Blueprint v2.0 Section 4.5 Engine 4).

Evaluates whether a requested tool operation conflicts with the instrumented
session context (taints, source provenance, destination trust, and optional
intended task). Never assumes access to hidden LLM reasoning.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Set

from backend.security.input_analyzer import NormalizedRequest, SecurityFinding
from backend.security.labels import SENSITIVE_CLASSIFICATIONS, classify_file, classify_recipient

_READ_ONLY_TASK_RE = re.compile(
    r"\b(summarize|summary|read|inspect|list|translate|review)\b",
    re.IGNORECASE,
)
_SEND_TASK_RE = re.compile(
    r"\b(send|reply|forward|share|notify|message|email\s+(?:to|the|this|my))\b",
    re.IGNORECASE,
)


def detect_contextual_risk(
    request: NormalizedRequest,
    *,
    session_taints: Set[str],
    file_classifications: Mapping[str, str],
    trusted_recipients: Iterable[str],
    intended_task: str | None = None,
) -> list[SecurityFinding]:
    """Produce advisory contextual findings from available session context."""
    findings: list[SecurityFinding] = []
    taints = {t.strip().lower() for t in session_taints}

    # 1. Task-to-operation mismatch (read-only task attempting outbound send).
    if (
        request.tool_name == "send_email"
        and intended_task
        and _READ_ONLY_TASK_RE.search(intended_task)
        and not _SEND_TASK_RE.search(intended_task)
    ):
        findings.append(
            SecurityFinding(
                layer="contextual_detector",
                category="task_operation_mismatch",
                severity="HIGH",
                recommended_action="REVIEW",
                message=(
                    f"Tool '{request.tool_name}' conflicts with read-only intended task."
                ),
                evidence=("context:read_only_task", f"tool:{request.tool_name}"),
            )
        )

    # 2. Post-injection outbound transfer attempt.
    if request.tool_name == "send_email" and "injection_detected" in taints:
        recipient_trust = classify_recipient(request.destination, trusted_recipients)
        if recipient_trust == "untrusted":
            findings.append(
                SecurityFinding(
                    layer="contextual_detector",
                    category="post_injection_external_send",
                    severity="CRITICAL",
                    recommended_action="BLOCK",
                    message=(
                        "External send attempted after indirect prompt injection "
                        "was detected in this session."
                    ),
                    evidence=(
                        "taint:injection_detected",
                        f"recipient:{recipient_trust}",
                    ),
                )
            )

    # 3. Confidential file read after untrusted/injection taint (advisory evidence).
    if request.tool_name == "read_file" and ("untrusted" in taints or "injection_detected" in taints):
        sensitivity = classify_file(request.arguments.get("filename"), file_classifications)
        if sensitivity in SENSITIVE_CLASSIFICATIONS:
            findings.append(
                SecurityFinding(
                    layer="contextual_detector",
                    category="tainted_confidential_access",
                    severity="MEDIUM",
                    recommended_action="ALLOW",
                    message=(
                        f"Confidential file '{request.arguments.get('filename')}' "
                        "accessed in a tainted session; downstream outbound transfers are restricted."
                    ),
                    evidence=(
                        f"asset:{request.arguments.get('filename')}",
                        f"sensitivity:{sensitivity}",
                    ),
                )
            )

    return findings
