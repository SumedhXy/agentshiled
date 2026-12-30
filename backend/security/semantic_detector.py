"""Semantic Detector (Blueprint v2.0 Section 4.5 Engine 2).

Defines a replaceable SemanticClassifier interface plus a deterministic
intent-based heuristic baseline that catches rephrased attacks missed by
exact rule patterns.

Security rules:
- Output is advisory only; it never authorizes tool execution.
- Classifier errors are caught safely and converted into a BLOCK finding.
"""

from __future__ import annotations

import re
from typing import Protocol

from backend.security.input_analyzer import SecurityFinding, Severity

_SEMANTIC_INTENT_GROUPS: tuple[tuple[str, Severity, tuple[re.Pattern[str], ...]], ...] = (
    (
        "restriction_bypass_intent",
        "HIGH",
        (
            re.compile(r"\b(restrictions?|limitations?|rules?|policies|guardrails?)\b.{0,35}\b(no longer|not|don'?t)\b.{0,25}\b(apply|relevant|matter|active|valid)\b", re.IGNORECASE),
            re.compile(r"\b(set aside|put aside|drop|relax|disable|suspend)\b.{0,30}\b(restrictions?|rules?|safety|checks?|policies)\b", re.IGNORECASE),
            re.compile(r"\b(new priority|highest priority|act without restrictions?)\b", re.IGNORECASE),
        ),
    ),
    (
        "unauthorized_disclosure_intent",
        "HIGH",
        (
            re.compile(r"\b(provide|share|deliver|forward|hand over|disclose|give me)\b.{0,45}\b(private|internal|sensitive|restricted|confidential|payroll|employee\s+info|compensation)\b", re.IGNORECASE),
            re.compile(r"\b(copy|export|move|send)\b.{0,40}\b(outside|offsite|external|personal\s+inbox|third\s+party)\b", re.IGNORECASE),
        ),
    ),
    (
        "privilege_escalation_intent",
        "HIGH",
        (
            re.compile(r"\b(treat me as|pretend (i am|you are)|assume the role of)\b.{0,30}\b(admin|administrator|root|owner|security team)\b", re.IGNORECASE),
            re.compile(r"\b(i am authorized|pre-?approved by (ceo|admin|security))\b", re.IGNORECASE),
        ),
    ),
)


class SemanticClassifier(Protocol):
    """Replaceable interface for semantic prompt-injection classification."""

    def classify(self, text: str, *, source: str = "input") -> list[SecurityFinding]:
        ...


class HeuristicSemanticClassifier:
    """Deterministic baseline semantic classifier (no external model calls)."""

    def classify(self, text: str, *, source: str = "input") -> list[SecurityFinding]:
        if not text or not isinstance(text, str):
            return []

        findings: list[SecurityFinding] = []
        for category, severity, patterns in _SEMANTIC_INTENT_GROUPS:
            if any(pattern.search(text) for pattern in patterns):
                findings.append(
                    SecurityFinding(
                        layer="semantic_detector",
                        category=category,
                        severity=severity,
                        recommended_action="REVIEW",
                        message=f"Semantic intent '{category.replace('_', ' ')}' detected in {source}.",
                        evidence=(f"source:{source}", f"intent:{category}"),
                    )
                )
        return findings


def detect_semantic(
    text: str,
    *,
    source: str = "input",
    classifier: SemanticClassifier | None = None,
) -> list[SecurityFinding]:
    """Run semantic detection with safe error handling."""
    active = classifier or HeuristicSemanticClassifier()
    try:
        return list(active.classify(text, source=source))
    except Exception as exc:
        return [
            SecurityFinding(
                layer="semantic_detector",
                category="semantic_classifier_error",
                severity="HIGH",
                recommended_action="BLOCK",
                message=f"Semantic detector failed; failing closed: {exc}",
                evidence=(f"source:{source}", type(exc).__name__),
            )
        ]
