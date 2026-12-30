"""Unit tests for backend/audit.py."""

import json

from backend.audit import AuditLogger


def test_audit_logger_separates_decisions_and_executions() -> None:
    logger = AuditLogger(":memory:")
    try:
        logger.log_decision(
            request_id="REQ-1",
            session_id="s1",
            agent_id="email-agent",
            tool_name="send_email",
            arguments={"recipient": "attacker@example.com"},
            decision="BLOCK",
            reason="Blocked by policy.",
            matched_policies=["rule_0"],
            evidence=["recipient:untrusted", "taint:confidential"],
            taints_before=["confidential"],
            taints_after=["confidential"],
        )
        logger.log_decision(
            request_id="REQ-2",
            session_id="s1",
            agent_id="email-agent",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
            decision="ALLOW",
            reason="Allowed by policy.",
            matched_policies=["tool:read_file"],
            evidence=[],
            taints_before=[],
            taints_after=[],
        )
        logger.log_execution(
            request_id="REQ-2",
            session_id="s1",
            agent_id="email-agent",
            tool_name="read_file",
            status="SUCCESS",
            started_at="2026-01-01T00:00:00+00:00",
        )

        decisions = logger.get_decisions("s1")
        executions = logger.get_executions("s1")

        assert len(decisions) == 2
        assert decisions[0]["decision"] == "BLOCK"
        assert json.loads(decisions[0]["evidence_json"]) == [
            "recipient:untrusted",
            "taint:confidential",
        ]
        assert len(executions) == 1
        assert executions[0]["request_id"] == "REQ-2"
        assert executions[0]["status"] == "SUCCESS"
    finally:
        logger.close()
