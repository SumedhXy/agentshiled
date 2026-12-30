"""Unit tests for backend/authorization.py."""

from backend.security.authorization import check_authorization, load_agent_permissions


def test_allows_registered_agent_permitted_tool() -> None:
    findings = check_authorization(
        agent_id="email-agent-01",
        tool_name="read_email",
    )
    assert findings == []


def test_blocks_unregistered_agent() -> None:
    findings = check_authorization(
        agent_id="rogue-agent",
        tool_name="read_email",
    )
    assert len(findings) == 1
    assert findings[0].category == "unregistered_agent"
    assert findings[0].recommended_action == "BLOCK"


def test_blocks_unauthorized_tool_for_limited_agent() -> None:
    perms = load_agent_permissions({"reader-agent": ["read_file"]})
    findings = check_authorization(
        agent_id="reader-agent",
        tool_name="send_email",
        agent_permissions=perms,
    )
    assert len(findings) == 1
    assert findings[0].category == "unauthorized_tool_access"
    assert findings[0].recommended_action == "BLOCK"


def test_blocks_empty_agent_id() -> None:
    findings = check_authorization(agent_id="  ", tool_name="read_file")
    assert len(findings) == 1
    assert findings[0].category == "invalid_agent_id"
    assert findings[0].recommended_action == "BLOCK"
