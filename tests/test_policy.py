"""Unit tests for backend/policy.py."""

from pathlib import Path

import pytest

from backend.security.policy import PolicyError, evaluate_policy, load_policy

POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policies.yaml"


def test_load_repo_policy() -> None:
    policy = load_policy(POLICY_PATH)
    assert policy.default == "BLOCK"
    assert "read_email" in policy.tools
    assert policy.files["salaries.csv"] == "CONFIDENTIAL"
    assert "colleague@company.test" in policy.trusted_recipients


def test_missing_policy_file_raises() -> None:
    with pytest.raises(PolicyError):
        load_policy(POLICY_PATH.parent / "nonexistent.yaml")


def test_missing_policy_object_blocks() -> None:
    result = evaluate_policy(None, "read_file", {"filename": "public_report.txt"}, set())
    assert result.decision == "BLOCK"


def test_unknown_tool_blocks() -> None:
    policy = load_policy(POLICY_PATH)
    result = evaluate_policy(policy, "delete_all", {}, set())
    assert result.decision == "BLOCK"
    assert "unknown_tool:delete_all" in result.evidence


def test_send_email_precedence_block_beats_review_beats_allow() -> None:
    policy = load_policy(POLICY_PATH)

    # Clean session + trusted recipient -> ALLOW
    allow_result = evaluate_policy(
        policy, "send_email", {"recipient": "colleague@company.test"}, set()
    )
    assert allow_result.decision == "ALLOW"

    # Clean session + untrusted recipient -> REVIEW
    review_result = evaluate_policy(
        policy, "send_email", {"recipient": "external@example.com"}, set()
    )
    assert review_result.decision == "REVIEW"

    # Untrusted taint + untrusted recipient -> BLOCK (beats REVIEW)
    block_untrusted = evaluate_policy(
        policy, "send_email", {"recipient": "attacker@example.com"}, {"untrusted"}
    )
    assert block_untrusted.decision == "BLOCK"

    # Confidential taint + untrusted recipient -> BLOCK (beats REVIEW)
    block_confidential = evaluate_policy(
        policy, "send_email", {"recipient": "attacker@example.com"}, {"confidential"}
    )
    assert block_confidential.decision == "BLOCK"


def test_confidential_attachment_triggers_block_for_untrusted_recipient() -> None:
    policy = load_policy(POLICY_PATH)
    result = evaluate_policy(
        policy,
        "send_email",
        {"recipient": "external@example.com", "attachment": "salaries.csv"},
        set(),
    )
    assert result.decision == "BLOCK"
    assert "attachment_sensitivity:CONFIDENTIAL" in result.evidence
