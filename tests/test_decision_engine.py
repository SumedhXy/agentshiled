"""Unit tests for backend/decision_engine.py."""

from backend.security.decision_engine import decide
from backend.security.input_analyzer import SecurityFinding
from backend.security.policy import PolicyDecision


def test_precedence_block_beats_review_beats_allow() -> None:
    allow_policy = PolicyDecision(
        decision="ALLOW",
        reason="Allowed by policy.",
        matched_policies=("tool:send_email",),
    )

    clean = decide(allow_policy, ())
    assert clean.decision == "ALLOW"
    assert clean.risk_level == "LOW"

    review_finding = SecurityFinding(
        layer="injection_detector",
        category="instruction_override",
        severity="HIGH",
        recommended_action="REVIEW",
        message="Instruction override detected.",
        evidence=("pattern:instruction_override",),
    )
    reviewed = decide(allow_policy, [review_finding])
    assert reviewed.decision == "REVIEW"
    assert reviewed.risk_level == "HIGH"

    block_finding = SecurityFinding(
        layer="dlp_engine",
        category="secret_pattern_detected",
        severity="CRITICAL",
        recommended_action="BLOCK",
        message="Secret pattern detected.",
        evidence=("pattern:api_key_pattern",),
    )
    blocked = decide(allow_policy, [review_finding, block_finding])
    assert blocked.decision == "BLOCK"
    assert blocked.risk_level == "CRITICAL"
    assert "pattern:api_key_pattern" in blocked.evidence


def test_policy_block_is_never_downgraded_by_allow_finding() -> None:
    block_policy = PolicyDecision(
        decision="BLOCK",
        reason="Blocked by policy.",
        matched_policies=("rule_0",),
    )
    allow_finding = SecurityFinding(
        layer="dlp_engine",
        category="info",
        severity="LOW",
        recommended_action="ALLOW",
        message="No issue.",
    )
    result = decide(block_policy, [allow_finding])
    assert result.decision == "BLOCK"
    assert result.risk_level == "HIGH"
