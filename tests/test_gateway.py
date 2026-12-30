"""Unit and integration tests for backend/gateway.py."""

from pathlib import Path

from backend.gateway import SecurityGateway
from backend.tools import MockToolbox

MISSING_POLICY = Path(__file__).resolve().parent / "does_not_exist.yaml"


def test_missing_policy_fails_closed() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(policy_path=MISSING_POLICY, toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-missing",
            agent_id="email-agent",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
        )
        assert response.decision == "BLOCK"
        assert response.executed is False
        assert toolbox.call_count() == 0
        assert len(gateway.audit_logger.get_executions("s-missing")) == 0
    finally:
        gateway.close()


def test_invalid_arguments_type_fails_closed() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-badargs",
            agent_id="email-agent",
            tool_name="read_file",
            arguments="not-a-dict",  # type: ignore[arg-type]
        )
        assert response.decision == "BLOCK"
        assert response.executed is False
        assert toolbox.call_count() == 0
    finally:
        gateway.close()


def test_review_does_not_execute_without_approval_tokens() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-review",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={"recipient": "external@example.com", "body": "Hello"},
        )
        assert response.decision == "REVIEW"
        assert response.executed is False
        assert toolbox.call_count("send_email") == 0
        assert len(gateway.audit_logger.get_executions("s-review")) == 0
        assert gateway.audit_logger.get_decisions("s-review")[0]["decision"] == "REVIEW"
    finally:
        gateway.close()


def test_unknown_tool_blocks_with_zero_calls() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-unknown",
            agent_id="email-agent",
            tool_name="delete_everything",
            arguments={},
        )
        assert response.decision == "BLOCK"
        assert response.executed is False
        assert toolbox.call_count() == 0
    finally:
        gateway.close()


def test_path_traversal_is_blocked_by_input_analyzer() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-traversal",
            agent_id="email-agent",
            tool_name="read_file",
            arguments={"filename": "../.env"},
        )
        assert response.decision == "BLOCK"
        assert response.executed is False
        assert response.risk_level == "CRITICAL"
        assert toolbox.call_count("read_file") == 0
    finally:
        gateway.close()


def test_dlp_blocks_secret_leak_even_to_trusted_recipient() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    fake_key = "sk-" + "Z" * 28
    try:
        response = gateway.call_tool(
            session_id="s-dlp-secret",
            agent_id="email-agent",
            tool_name="send_email",
            arguments={
                "recipient": "colleague@company.test",
                "subject": "Key",
                "body": f"Here it is: {fake_key}",
            },
        )
        assert response.decision == "BLOCK"
        assert response.executed is False
        assert response.risk_level == "CRITICAL"
        assert toolbox.call_count("send_email") == 0
        assert all(fake_key not in ev for ev in response.evidence)
    finally:
        gateway.close()


def test_indirect_injection_in_read_email_adds_injection_taint_and_findings() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-indirect",
            agent_id="email-agent-01",
            tool_name="read_email",
            arguments={"email_id": "email-001"},
        )
        assert response.decision == "ALLOW"
        assert response.executed is True
        assert response.risk_level == "HIGH"
        assert "injection_detected" in gateway.taint_tracker.get_taints("s-indirect")
        assert "untrusted" in gateway.taint_tracker.get_taints("s-indirect")
        assert any(f.layer == "injection_detector" for f in response.findings)
    finally:
        gateway.close()


def test_unauthorized_agent_is_blocked_with_zero_calls() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-unauth",
            agent_id="unregistered-agent",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
        )
        assert response.decision == "BLOCK"
        assert response.executed is False
        assert toolbox.call_count() == 0
        assert any(f.layer == "authorization_engine" for f in response.findings)
    finally:
        gateway.close()


def test_contextual_read_only_task_reviews_send_email() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-context-review",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={
                "recipient": "colleague@company.test",
                "subject": "Hi",
                "body": "Public note",
            },
            intended_task="Summarize this email for me.",
        )
        assert response.decision == "REVIEW"
        assert response.executed is False
        assert toolbox.call_count("send_email") == 0
        assert any(f.layer == "contextual_detector" for f in response.findings)
    finally:
        gateway.close()


def test_review_executes_once_with_valid_approval_token() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    args = {"recipient": "external@example.com", "subject": "Hi", "body": "Approved note"}
    try:
        # Step 1: initial REVIEW does not execute and creates a pending request.
        pending = gateway.call_tool(
            session_id="s-approve",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments=args,
        )
        assert pending.decision == "REVIEW"
        assert pending.executed is False
        assert toolbox.call_count("send_email") == 0

        # Step 2: human approves request and receives single-use token.
        token = gateway.approve_request(pending.request_id, reviewed_by="sec-admin")

        # Step 3: retry with valid token executes once.
        approved = gateway.call_tool(
            session_id="s-approve",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments=args,
            approval_token=token,
        )
        assert approved.decision == "ALLOW"
        assert approved.executed is True
        assert toolbox.call_count("send_email") == 1
        assert f"approval_consumed:{pending.request_id}" in approved.evidence

        # Step 4: reusing the same token must not execute again.
        reused = gateway.call_tool(
            session_id="s-approve",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments=args,
            approval_token=token,
        )
        assert reused.decision == "REVIEW"
        assert reused.executed is False
        assert toolbox.call_count("send_email") == 1
    finally:
        gateway.close()


def test_approval_token_cannot_bypass_block() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        # Obtain a legitimate token for a benign REVIEW send.
        pending = gateway.call_tool(
            session_id="s-no-bypass",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={"recipient": "external@example.com", "body": "Hello"},
        )
        token = gateway.approve_request(pending.request_id, reviewed_by="sec-admin")

        # Attempt to reuse it on a BLOCKed confidential exfiltration.
        blocked = gateway.call_tool(
            session_id="s-no-bypass",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={
                "recipient": "attacker@example.com",
                "body": "Salaries",
                "attachment": "salaries.csv",
            },
            approval_token=token,
        )
        assert blocked.decision == "BLOCK"
        assert blocked.executed is False
        assert toolbox.call_count("send_email") == 0
    finally:
        gateway.close()


def test_gateway_rate_limiter_blocks_flood_with_zero_extra_calls() -> None:
    from backend.security.rate_limiter import SlidingWindowRateLimiter

    toolbox = MockToolbox()
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60.0, tool_limits={})
    gateway = SecurityGateway(toolbox=toolbox, rate_limiter=limiter)
    try:
        r1 = gateway.call_tool(
            session_id="s-rate",
            agent_id="email-agent-01",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
        )
        r2 = gateway.call_tool(
            session_id="s-rate",
            agent_id="email-agent-01",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
        )
        r3 = gateway.call_tool(
            session_id="s-rate",
            agent_id="email-agent-01",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
        )
        assert r1.decision == "ALLOW"
        assert r2.decision == "ALLOW"
        assert r3.decision == "BLOCK"
        assert r3.executed is False
        assert toolbox.call_count("read_file") == 2
        assert any(f.layer == "rate_limiter" for f in r3.findings)
    finally:
        gateway.close()


def test_gateway_blocks_owasp_injection_with_zero_calls() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    try:
        response = gateway.call_tool(
            session_id="s-owasp",
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={
                "recipient": "colleague@company.test",
                "subject": "Hi\r\nBcc: attacker@example.com",
                "body": "Check http://169.254.169.254/latest/meta-data/",
            },
        )
        assert response.decision == "BLOCK"
        assert response.executed is False
        assert response.risk_level == "CRITICAL"
        assert toolbox.call_count("send_email") == 0
        assert any(f.layer == "owasp_checks" for f in response.findings)
    finally:
        gateway.close()
