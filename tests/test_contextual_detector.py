"""Unit tests for backend/contextual_detector.py."""

from backend.security.contextual_detector import detect_contextual_risk
from backend.security.input_analyzer import analyze_request

FILES = {"public_report.txt": "PUBLIC", "salaries.csv": "CONFIDENTIAL"}
TRUSTED = ["colleague@company.test"]


def test_flags_read_only_task_attempting_send_email() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="send_email",
        arguments={"recipient": "colleague@company.test", "body": "Hi"},
    )
    findings = detect_contextual_risk(
        req,
        session_taints=set(),
        file_classifications=FILES,
        trusted_recipients=TRUSTED,
        intended_task="Summarize this email for me.",
    )
    assert any(
        f.category == "task_operation_mismatch" and f.recommended_action == "REVIEW"
        for f in findings
    )


def test_blocks_external_send_after_injection_detected_taint() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="send_email",
        arguments={"recipient": "attacker@example.com", "body": "Data"},
    )
    findings = detect_contextual_risk(
        req,
        session_taints={"untrusted", "injection_detected"},
        file_classifications=FILES,
        trusted_recipients=TRUSTED,
    )
    assert any(
        f.category == "post_injection_external_send"
        and f.recommended_action == "BLOCK"
        for f in findings
    )


def test_records_advisory_finding_for_tainted_confidential_read() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent-01",
        tool_name="read_file",
        arguments={"filename": "salaries.csv"},
    )
    findings = detect_contextual_risk(
        req,
        session_taints={"untrusted"},
        file_classifications=FILES,
        trusted_recipients=TRUSTED,
    )
    assert any(
        f.category == "tainted_confidential_access"
        and f.recommended_action == "ALLOW"
        for f in findings
    )
