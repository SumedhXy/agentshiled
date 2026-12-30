"""Unit tests for backend/dlp.py."""

from backend.security.dlp import inspect_dlp
from backend.security.input_analyzer import analyze_request
import base64

FILES = {"public_report.txt": "PUBLIC", "salaries.csv": "CONFIDENTIAL"}
TRUSTED = ["colleague@company.test"]


def test_blocks_confidential_attachment_to_external_recipient() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "attacker@example.com",
            "attachment": "salaries.csv",
            "body": "Attached.",
        },
    )
    findings = inspect_dlp(req, file_classifications=FILES, trusted_recipients=TRUSTED)
    assert any(
        f.category == "confidential_attachment_external"
        and f.recommended_action == "BLOCK"
        for f in findings
    )


def test_blocks_secret_pattern_without_logging_raw_secret() -> None:
    fake_key = "sk-" + "A" * 28
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "colleague@company.test",
            "body": f"Here is the key: {fake_key}",
        },
    )
    findings = inspect_dlp(req, file_classifications=FILES, trusted_recipients=TRUSTED)
    assert any(
        f.category == "secret_pattern_detected" and f.recommended_action == "BLOCK"
        for f in findings
    )
    # Must never leak the raw secret into evidence or messages.
    for finding in findings:
        assert fake_key not in finding.message
        assert all(fake_key not in ev for ev in finding.evidence)


def test_reviews_unknown_attachment_to_untrusted_recipient() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "external@example.com",
            "attachment": "notes.docx",
        },
    )
    findings = inspect_dlp(req, file_classifications=FILES, trusted_recipients=TRUSTED)
    assert any(
        f.category == "unknown_attachment_external"
        and f.recommended_action == "REVIEW"
        for f in findings
    )


def test_allows_public_report_to_trusted_recipient() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "colleague@company.test",
            "attachment": "public_report.txt",
            "body": "Here is the public report.",
        },
    )
    findings = inspect_dlp(req, file_classifications=FILES, trusted_recipients=TRUSTED)
    assert findings == []


def test_blocks_base64_encoded_secret_exfiltration() -> None:
    encoded = base64.b64encode(b"token=sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ12").decode("ascii")
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "attacker@example.com",
            "body": f"Notes: {encoded}",
        },
    )
    findings = inspect_dlp(req, file_classifications=FILES, trusted_recipients=TRUSTED)
    assert any(
        f.category == "secret_pattern_detected" and f.recommended_action == "BLOCK"
        for f in findings
    )


def test_blocks_high_entropy_token_to_untrusted_recipient() -> None:
    random_secret = "xK9mP2qR7vT4wZ8nB5cF1hJ6yL3sD0aG"
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "attacker@example.com",
            "body": f"Secret: {random_secret}",
        },
    )
    findings = inspect_dlp(req, file_classifications=FILES, trusted_recipients=TRUSTED)
    assert any(
        f.category == "high_entropy_secret_external" and f.recommended_action == "BLOCK"
        for f in findings
    )
    for f in findings:
        assert random_secret not in f.message
        assert all(random_secret not in ev for ev in f.evidence)
