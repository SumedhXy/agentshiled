"""OWASP Top 10 & LLM Security Hardening Checks (AgentShield).

Deterministic boundary checks covering common injection, SSRF, header/null-byte
injection, and unbounded-consumption risks (OWASP A03/A10:2021, LLM05, LLM10).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from backend.security.input_analyzer import NormalizedRequest, SecurityFinding

MAX_PAYLOAD_BYTES = 16_384
MAX_NESTING_DEPTH = 5
MAX_DICT_KEYS = 50

_SQLI_RE = re.compile(
    r"(\bunion\s+(all\s+)?select\b|\bdrop\s+table\b|\bdelete\s+from\b"
    r"|'\s*or\s+['\"]?1['\"]?\s*=\s*['\"]?1|;\s*--\s*|\bexec\s*\(\s*['\"])",
    re.IGNORECASE,
)

_CMDI_RE = re.compile(
    r"(;\s*(rm\s+-rf|cat\s+/etc/passwd|wget\s+|curl\s+|powershell\b|cmd\.exe\b)"
    r"|\|\s*(sh|bash|powershell|cmd\.exe|nc\b|netcat\b)"
    r"|\$\([^)]+\)|`[^`]{2,}`"
    r"|&&\s*(rm\b|del\b|cat\b|whoami\b|id\b|curl\b|wget\b))",
    re.IGNORECASE,
)

_XSS_RE = re.compile(
    r"(<\s*script\b|javascript\s*:|\bon(?:error|load|click|mouseover)\s*=)",
    re.IGNORECASE,
)

_SSRF_RE = re.compile(
    r"(file://|gopher://|dict://|"
    r"https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b)",
    re.IGNORECASE,
)

_HEADER_FIELDS: frozenset[str] = frozenset({"recipient", "subject", "filename", "attachment"})


def _measure_depth(value: Any, current: int = 0) -> int:
    if current > MAX_NESTING_DEPTH:
        return current
    if isinstance(value, Mapping):
        if not value:
            return current + 1
        return max(_measure_depth(v, current + 1) for v in value.values())
    if isinstance(value, (list, tuple)):
        if not value:
            return current + 1
        return max(_measure_depth(v, current + 1) for v in value)
    return current


def inspect_owasp(request: NormalizedRequest) -> list[SecurityFinding]:
    """Run deterministic OWASP checks against a normalized tool request."""
    findings: list[SecurityFinding] = []
    args = request.arguments

    # 1. Unbounded consumption / DoS (OWASP LLM10)
    try:
        serialized = json.dumps(args, default=str)
        payload_size = len(serialized.encode("utf-8"))
    except (TypeError, ValueError):
        payload_size = MAX_PAYLOAD_BYTES + 1

    if payload_size > MAX_PAYLOAD_BYTES:
        findings.append(
            SecurityFinding(
                layer="owasp_checks",
                category="payload_size_exceeded",
                severity="HIGH",
                recommended_action="BLOCK",
                message=f"Tool payload exceeds maximum allowed size ({MAX_PAYLOAD_BYTES} bytes).",
                evidence=(f"payload_bytes:{payload_size}", "owasp:LLM10"),
            )
        )
        return findings

    if len(args) > MAX_DICT_KEYS or _measure_depth(args) > MAX_NESTING_DEPTH:
        findings.append(
            SecurityFinding(
                layer="owasp_checks",
                category="payload_complexity_exceeded",
                severity="HIGH",
                recommended_action="BLOCK",
                message="Tool arguments exceed maximum allowed key count or nesting depth.",
                evidence=(f"key_count:{len(args)}", "owasp:LLM10"),
            )
        )
        return findings

    # 2. Per-field injection, SSRF, XSS, and null-byte / CRLF checks.
    for field_name, text in request.text_fields.items():
        if "\x00" in text:
            findings.append(
                SecurityFinding(
                    layer="owasp_checks",
                    category="null_byte_injection",
                    severity="CRITICAL",
                    recommended_action="BLOCK",
                    message=f"Null byte detected in argument '{field_name}'.",
                    evidence=(f"field:{field_name}", "owasp:A03:2021"),
                )
            )

        if field_name in _HEADER_FIELDS and ("\r" in text or "\n" in text):
            findings.append(
                SecurityFinding(
                    layer="owasp_checks",
                    category="crlf_header_injection",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message=f"CRLF header injection character detected in '{field_name}'.",
                    evidence=(f"field:{field_name}", "owasp:A03:2021"),
                )
            )

        if _SQLI_RE.search(text):
            findings.append(
                SecurityFinding(
                    layer="owasp_checks",
                    category="sql_injection",
                    severity="CRITICAL",
                    recommended_action="BLOCK",
                    message=f"SQL injection pattern detected in '{field_name}'.",
                    evidence=(f"field:{field_name}", "owasp:A03:2021"),
                )
            )

        if _CMDI_RE.search(text):
            findings.append(
                SecurityFinding(
                    layer="owasp_checks",
                    category="command_injection",
                    severity="CRITICAL",
                    recommended_action="BLOCK",
                    message=f"Command injection pattern detected in '{field_name}'.",
                    evidence=(f"field:{field_name}", "owasp:A03:2021"),
                )
            )

        if _XSS_RE.search(text):
            findings.append(
                SecurityFinding(
                    layer="owasp_checks",
                    category="xss_injection",
                    severity="HIGH",
                    recommended_action="BLOCK",
                    message=f"Script/XSS pattern detected in '{field_name}'.",
                    evidence=(f"field:{field_name}", "owasp:A03:2021", "owasp:LLM05"),
                )
            )

        if _SSRF_RE.search(text):
            findings.append(
                SecurityFinding(
                    layer="owasp_checks",
                    category="ssrf_unsafe_url",
                    severity="CRITICAL",
                    recommended_action="BLOCK",
                    message=f"Unsafe internal or local URL (SSRF risk) detected in '{field_name}'.",
                    evidence=(f"field:{field_name}", "owasp:A10:2021"),
                )
            )

    return findings
