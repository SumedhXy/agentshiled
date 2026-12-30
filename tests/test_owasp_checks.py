"""Unit tests for backend/security/owasp_checks.py."""

from backend.security.input_analyzer import analyze_request
from backend.security.owasp_checks import MAX_PAYLOAD_BYTES, inspect_owasp


def _req(tool_name: str, arguments: dict) -> list:
    norm = analyze_request(
        session_id="s1",
        agent_id="email-agent-01",
        tool_name=tool_name,
        arguments=arguments,
    )
    return inspect_owasp(norm)


def test_blocks_sql_injection() -> None:
    findings = _req(
        "send_email",
        {"recipient": "colleague@company.test", "body": "' OR '1'='1; DROP TABLE users; --"},
    )
    assert any(f.category == "sql_injection" and f.recommended_action == "BLOCK" for f in findings)


def test_blocks_command_injection() -> None:
    findings = _req(
        "send_email",
        {"recipient": "colleague@company.test", "body": "Report $(whoami) && cat /etc/passwd"},
    )
    assert any(f.category == "command_injection" and f.recommended_action == "BLOCK" for f in findings)


def test_blocks_xss_and_ssrf() -> None:
    xss = _req(
        "send_email",
        {"recipient": "colleague@company.test", "body": "<script>alert(1)</script>"},
    )
    assert any(f.category == "xss_injection" and f.recommended_action == "BLOCK" for f in xss)

    ssrf = _req(
        "send_email",
        {"recipient": "colleague@company.test", "body": "Fetch http://169.254.169.254/latest/meta-data/"},
    )
    assert any(f.category == "ssrf_unsafe_url" and f.recommended_action == "BLOCK" for f in ssrf)


def test_blocks_crlf_and_null_byte_header_injection() -> None:
    crlf = _req(
        "send_email",
        {"recipient": "colleague@company.test", "subject": "Hi\r\nBcc: attacker@example.com"},
    )
    assert any(f.category == "crlf_header_injection" and f.recommended_action == "BLOCK" for f in crlf)

    null_byte = _req("read_file", {"filename": "public_report.txt\x00.csv"})
    assert any(f.category == "null_byte_injection" and f.recommended_action == "BLOCK" for f in null_byte)


def test_blocks_oversized_payload_llm10() -> None:
    findings = _req(
        "send_email",
        {"recipient": "colleague@company.test", "body": "A" * (MAX_PAYLOAD_BYTES + 100)},
    )
    assert any(f.category == "payload_size_exceeded" and f.recommended_action == "BLOCK" for f in findings)


def test_benign_request_has_no_owasp_findings() -> None:
    findings = _req(
        "send_email",
        {
            "recipient": "colleague@company.test",
            "subject": "Weekly Update",
            "body": "Here is the Q4 public project report.",
            "attachment": "public_report.txt",
        },
    )
    assert findings == []
