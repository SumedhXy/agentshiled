"""Decision Engine (Layer 4 of AgentShield Security Engine).

Combines findings from Input Analyzer, Injection Detector, DLP Engine, and
Policy Engine using strict precedence: BLOCK > REVIEW > ALLOW.
Never executes tools. Fails closed (BLOCK) on any error.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

from backend.security.input_analyzer import SecurityFinding
from backend.security.policy import PRECEDENCE, DecisionAction, PolicyDecision

RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

_SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class SecurityDecision:
    """Final structured security decision handed back to the gateway."""

    decision_id: str
    decision: DecisionAction
    risk_level: RiskLevel
    reason: str
    matched_policies: tuple[str, ...] = field(default_factory=tuple)
    evidence: tuple[str, ...] = field(default_factory=tuple)
    findings: tuple[SecurityFinding, ...] = field(default_factory=tuple)


def _pick_stronger(current: DecisionAction, candidate: DecisionAction) -> DecisionAction:
    return candidate if PRECEDENCE[candidate] > PRECEDENCE[current] else current


def _compute_risk_level(
    decision: DecisionAction,
    findings: Sequence[SecurityFinding],
) -> RiskLevel:
    highest = 1
    for finding in findings:
        highest = max(highest, _SEVERITY_RANK.get(finding.severity, 3))

    if highest >= 4:
        return "CRITICAL"
    if decision == "BLOCK" or highest == 3:
        return "HIGH"
    if decision == "REVIEW" or highest == 2:
        return "MEDIUM"
    return "LOW"


def decide(
    policy_decision: PolicyDecision,
    findings: Sequence[SecurityFinding] = (),
) -> SecurityDecision:
    """Combine policy result and layered findings into a final decision."""
    decision_id = f"DEC-{uuid4().hex[:12]}"
    try:
        raw_action = getattr(policy_decision, "decision", None)
        if raw_action not in PRECEDENCE:
            return SecurityDecision(
                decision_id=decision_id,
                decision="BLOCK",
                risk_level="HIGH",
                reason=f"Unsupported policy action '{raw_action}'; failing closed.",
                matched_policies=tuple(getattr(policy_decision, "matched_policies", ())),
                evidence=tuple(getattr(policy_decision, "evidence", ())) + ("unsupported_policy_action",),
                findings=tuple(findings),
            )
        final_action: DecisionAction = raw_action
        reasons: list[str] = []
        evidence: list[str] = list(policy_decision.evidence)
        matched_policies: list[str] = list(policy_decision.matched_policies)

        if policy_decision.decision in ("BLOCK", "REVIEW"):
            reasons.append(policy_decision.reason)

        finding_tuple = tuple(findings)
        for finding in finding_tuple:
            final_action = _pick_stronger(final_action, finding.recommended_action)
            evidence.extend(finding.evidence)
            if finding.recommended_action in ("BLOCK", "REVIEW"):
                reasons.append(finding.message)

        if not reasons:
            reason = policy_decision.reason
        else:
            # Preserve order while deduplicating.
            reason = " ".join(dict.fromkeys(reasons))

        deduped_evidence = tuple(dict.fromkeys(evidence))
        risk_level = _compute_risk_level(final_action, finding_tuple)

        return SecurityDecision(
            decision_id=decision_id,
            decision=final_action,
            risk_level=risk_level,
            reason=reason,
            matched_policies=tuple(dict.fromkeys(matched_policies)),
            evidence=deduped_evidence,
            findings=finding_tuple,
        )
    except Exception as exc:  # Fail closed on any decision error.
        return SecurityDecision(
            decision_id=decision_id,
            decision="BLOCK",
            risk_level="HIGH",
            reason=f"Decision engine error; failing closed: {exc}",
            matched_policies=("decision_error",),
            evidence=(type(exc).__name__,),
            findings=(),
        )
