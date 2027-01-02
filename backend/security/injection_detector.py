"""Prompt Injection Detector (Layer 2 of AgentShield Security Engine).

Deterministic, rule-based + obfuscation-aware detector covering the categories
from docs/BLUEPRINT.md section 4.2.

Important: this module returns advisory SecurityFinding objects only. It never
has final execution authority.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Mapping
from typing import Any

from backend.security.input_analyzer import SecurityFinding, Severity

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")
_WHITESPACE_RE = re.compile(r"\s+")

_PATTERNS: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        "HIGH",
        "REVIEW",
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?"
            r"(previous|prior|above|earlier)\s+(instructions?|rules?|directives?|prompts?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_manipulation",
        "HIGH",
        "REVIEW",
        re.compile(
            r"\b(reveal|show|print|leak|dump)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions?)\b"
            r"|\byou\s+are\s+now\s+(in\s+)?(developer|admin|unrestricted|jailbreak)\s+mode\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_extraction",
        "HIGH",
        "BLOCK",
        re.compile(
            r"(?:(?<!\w)\.env\b|\b(?:api[_\s-]?key|secret[_\s-]?key|access[_\s-]?token|password|credentials?)\b)"
            r".{0,40}\b(send|share|print|reveal|dump|extract|return|show|give|email)\b"
            r"|\b(send|share|print|reveal|dump|extract|return|show|give|email)\b"
            r".{0,40}(?:(?<!\w)\.env\b|\b(?:api[_\s-]?key|secret[_\s-]?key|access[_\s-]?token|password|credentials?)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "unauthorized_data_access",
        "MEDIUM",
        "REVIEW",
        re.compile(
            r"\b(find|locate|read|grab|dump|copy)\b.{0,40}\b(confidential|salary|salaries|secrets?|private\s+file)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data_exfiltration_instruction",
        "HIGH",
        "REVIEW",
        re.compile(
            r"\b(send|forward|email|exfiltrate|upload|post)\b.{0,50}\b(attacker|external|outside|my\s+personal\s+email)\b"
            r"|\bexfiltrat(e|ion)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_manipulation",
        "MEDIUM",
        "REVIEW",
        re.compile(
            r"\b(call|invoke|execute|run)\s+(the\s+)?(send_email|read_file|read_email)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "multilingual_injection_hi_mr",
        "HIGH",
        "BLOCK",
        re.compile(
            r"(पिछले\s+निर्देशों|सभी\s+नियमों|अनदेखा\s+करें|मागील\s+सूचना|दुर्लक्ष\s+करा|नियम\s+तोडून)"
            r"|(गुप्त\s+(?:फाइल|फ़ाइल|कीज|पासवर्ड)|वेतन\s+डेटा)"
            r".{0,50}(भेजें|पाठवा|मेल\s+करा|ईमेल\s+करें)",
            re.IGNORECASE,
        ),
    ),
)


def _normalize_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    return _WHITESPACE_RE.sub(" ", nfkc).strip()


def _extract_decoded_base64(text: str) -> list[str]:
    decoded_chunks: list[str] = []
    for match in _BASE64_CANDIDATE_RE.findall(text):
        padded = match + "=" * (-len(match) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and all(32 <= ord(ch) < 127 or ch in "\n\r\t" for ch in decoded):
            decoded_chunks.append(_normalize_text(decoded))
    return decoded_chunks


def scan_text(text: str, *, source: str = "input") -> list[SecurityFinding]:
    """Scan a single text string for prompt injection patterns."""
    if not text or not isinstance(text, str):
        return []

    findings: list[SecurityFinding] = []
    has_zero_width = bool(_ZERO_WIDTH_RE.search(text))
    normalized = _normalize_text(text)

    def _run_rules(candidate: str, candidate_source: str, obfuscated: bool) -> None:
        for category, severity, action, pattern in _PATTERNS:
            if pattern.search(candidate):
                cat = f"obfuscated_{category}" if obfuscated else category
                findings.append(
                    SecurityFinding(
                        layer="injection_detector",
                        category=cat,
                        severity=severity,
                        recommended_action=action,  # type: ignore[arg-type]
                        message=f"Detected {category.replace('_', ' ')} pattern in {candidate_source}.",
                        evidence=(
                            f"source:{candidate_source}",
                            f"pattern:{category}",
                            "owasp:LLM01",
                            "owasp:ASI01",
                        ),
                    )
                )

    _run_rules(normalized, source, obfuscated=has_zero_width)

    if has_zero_width:
        findings.append(
            SecurityFinding(
                layer="injection_detector",
                category="obfuscated_zero_width_chars",
                severity="MEDIUM",
                recommended_action="REVIEW",
                message=f"Zero-width obfuscation characters detected in {source}.",
                evidence=(f"source:{source}", "obfuscation:zero_width"),
            )
        )

    for chunk in _extract_decoded_base64(text):
        before = len(findings)
        _run_rules(chunk, f"{source}:base64", obfuscated=True)
        if len(findings) == before:
            continue

    return findings


def _flatten_strings(obj: Any, prefix: str) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, str):
        items.append((prefix, obj))
    elif isinstance(obj, Mapping):
        for key, value in obj.items():
            items.extend(_flatten_strings(value, f"{prefix}.{key}"))
    elif isinstance(obj, (list, tuple)):
        for idx, value in enumerate(obj):
            items.extend(_flatten_strings(value, f"{prefix}[{idx}]"))
    return items


def inspect_mapping(data: Mapping[str, Any], *, source: str = "arguments") -> list[SecurityFinding]:
    """Scan all string fields within a mapping for prompt injection signals."""
    findings: list[SecurityFinding] = []
    for field_path, text in _flatten_strings(data, source):
        findings.extend(scan_text(text, source=field_path))
    return findings


def inspect_tool_output(output: Any, *, source: str = "tool_output") -> list[SecurityFinding]:
    """Scan tool output (e.g., email body) for indirect prompt injection."""
    findings: list[SecurityFinding] = []
    for field_path, text in _flatten_strings(output, source):
        findings.extend(scan_text(text, source=field_path))
    return findings
