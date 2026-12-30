"""Detection Aggregator (Blueprint v2.0 Section 4.6).

Runs Content Normalization, Rule-Based/Obfuscation detection, and Semantic
detection, deduplicates overlapping findings, and produces a structured,
explainable DetectionReport.

Does not average scores and never makes final enforcement decisions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

from backend.security.content_normalizer import normalize_content
from backend.security.injection_detector import scan_text
from backend.security.input_analyzer import SecurityFinding
from backend.security.semantic_detector import SemanticClassifier, detect_semantic

DetectionStatus = Literal["CLEAN", "SUSPICIOUS"]


@dataclass(frozen=True)
class DetectionReport:
    """Aggregated findings across all content-inspection detectors."""

    content_id: str
    source: str
    status: DetectionStatus
    findings: tuple[SecurityFinding, ...] = field(default_factory=tuple)
    detectors_triggered: tuple[str, ...] = field(default_factory=tuple)
    transformations: tuple[str, ...] = field(default_factory=tuple)


_ACTION_RANK: dict[str, int] = {"ALLOW": 1, "REVIEW": 2, "BLOCK": 3}
_SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def deduplicate_findings(findings: list[SecurityFinding]) -> tuple[SecurityFinding, ...]:
    """Deduplicate identical (layer, category, evidence) while keeping the strongest action."""
    by_key: dict[tuple[str, str, tuple[str, ...]], int] = {}
    unique: list[SecurityFinding] = []
    for finding in findings:
        key = (finding.layer, finding.category, finding.evidence)
        if key not in by_key:
            by_key[key] = len(unique)
            unique.append(finding)
        else:
            idx = by_key[key]
            existing = unique[idx]
            if (
                _ACTION_RANK.get(finding.recommended_action, 0)
                > _ACTION_RANK.get(existing.recommended_action, 0)
                or (
                    _ACTION_RANK.get(finding.recommended_action, 0)
                    == _ACTION_RANK.get(existing.recommended_action, 0)
                    and _SEVERITY_RANK.get(finding.severity, 0)
                    > _SEVERITY_RANK.get(existing.severity, 0)
                )
            ):
                unique[idx] = finding
    return tuple(unique)


def inspect_content(
    text: str,
    *,
    source: str = "content",
    content_id: str | None = None,
    semantic_classifier: SemanticClassifier | None = None,
) -> DetectionReport:
    """Normalize text and run rule-based, obfuscation, and semantic detectors."""
    cid = content_id or f"CNT-{uuid4().hex[:10]}"
    normalized = normalize_content(text)
    raw_findings: list[SecurityFinding] = []

    if normalized.truncated:
        raw_findings.append(
            SecurityFinding(
                layer="content_normalizer",
                category="content_truncated",
                severity="HIGH",
                recommended_action="BLOCK",
                message="Content exceeded maximum inspection length and was truncated; failing closed.",
                evidence=("content:truncated", "owasp:LLM01"),
            )
        )

    candidates: list[tuple[str, str]] = [(source, normalized.normalized)]
    for seg in normalized.hidden_segments:
        candidates.append((f"{source}:html_hidden", seg))
    for seg in normalized.decoded_segments:
        candidates.append((f"{source}:base64", seg))

    for candidate_source, candidate_text in candidates:
        if not candidate_text:
            continue
        raw_findings.extend(scan_text(candidate_text, source=candidate_source))
        raw_findings.extend(
            detect_semantic(
                candidate_text,
                source=candidate_source,
                classifier=semantic_classifier,
            )
        )

    if normalized.truncated:
        raw_findings.append(
            SecurityFinding(
                layer="content_normalizer",
                category="content_truncated",
                severity="MEDIUM",
                recommended_action="REVIEW",
                message=f"Content from {source} exceeded maximum inspection length and was truncated.",
                evidence=(f"source:{source}", "content:truncated"),
            )
        )

    unique_findings = deduplicate_findings(raw_findings)
    triggered = tuple(dict.fromkeys(f.layer for f in unique_findings))
    suspicious = any(
        f.recommended_action in ("REVIEW", "BLOCK") for f in unique_findings
    )

    return DetectionReport(
        content_id=cid,
        source=source,
        status="SUSPICIOUS" if suspicious else "CLEAN",
        findings=unique_findings,
        detectors_triggered=triggered,
        transformations=normalized.transformations,
    )
