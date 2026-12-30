"""Unit tests for backend/approvals.py."""

import pytest

from backend.approvals import ApprovalManager


def test_approve_and_consume_single_use_token() -> None:
    mgr = ApprovalManager(default_ttl_seconds=60)
    args = {"recipient": "external@example.com", "body": "Hello"}
    record = mgr.create_pending(
        request_id="REQ-1",
        decision_id="DEC-1",
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="send_email",
        arguments=args,
    )
    assert record.status == "PENDING"
    assert len(mgr.list_pending()) == 1

    token = mgr.approve("REQ-1", reviewed_by="security-admin")
    assert record.status == "APPROVED"

    consumed = mgr.consume_token(
        token=token,
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="send_email",
        arguments=args,
    )
    assert consumed is not None
    assert consumed.status == "CONSUMED"

    # Reusing the same token must fail.
    reused = mgr.consume_token(
        token=token,
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="send_email",
        arguments=args,
    )
    assert reused is None


def test_token_rejects_tampered_arguments_or_wrong_session() -> None:
    mgr = ApprovalManager(default_ttl_seconds=60)
    args = {"recipient": "external@example.com", "body": "Approved text"}
    mgr.create_pending(
        request_id="REQ-2",
        decision_id="DEC-2",
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="send_email",
        arguments=args,
    )
    token = mgr.approve("REQ-2", reviewed_by="admin")

    # Tampered body
    assert (
        mgr.consume_token(
            token=token,
            session_id="s1",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={"recipient": "external@example.com", "body": "Evil text"},
        )
        is None
    )

    # Wrong session
    assert (
        mgr.consume_token(
            token=token,
            session_id="s-other",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments=args,
        )
        is None
    )


def test_expired_token_is_rejected() -> None:
    mgr = ApprovalManager(default_ttl_seconds=-1)
    args = {"recipient": "external@example.com"}
    mgr.create_pending(
        request_id="REQ-3",
        decision_id="DEC-3",
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="send_email",
        arguments=args,
    )
    with pytest.raises(ValueError, match="expired"):
        mgr.approve("REQ-3", reviewed_by="admin")
