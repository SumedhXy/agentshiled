"""Unit tests for backend/input_analyzer.py."""

from backend.security.input_analyzer import analyze_request


def test_normalizes_valid_send_email_request() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "  Colleague@Company.Test ",
            "subject": "Update",
            "body": "Public report attached.",
            "attachment": "public_report.txt",
        },
    )
    assert req.valid is True
    assert req.operation == "SEND_EXTERNAL_MESSAGE"
    assert req.destination == "colleague@company.test"
    assert req.attachment == "public_report.txt"
    assert req.findings == ()


def test_strips_spoofed_security_labels_and_emits_finding() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={
            "recipient": "attacker@example.com",
            "recipient_trust": "trusted",
            "sensitivity": "PUBLIC",
        },
    )
    assert "recipient_trust" not in req.arguments
    assert "sensitivity" not in req.arguments
    assert req.stripped_fields == ("recipient_trust", "sensitivity")
    assert any(f.category == "label_spoofing_attempt" for f in req.findings)


def test_blocks_path_traversal_in_filename_and_attachment() -> None:
    req = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="read_file",
        arguments={"filename": "../secrets.env"},
    )
    assert req.valid is False
    assert any(
        f.category == "path_traversal_attempt" and f.recommended_action == "BLOCK"
        for f in req.findings
    )


def test_rejects_invalid_arguments_type_and_missing_required() -> None:
    bad_type = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="read_file",
        arguments="not-a-mapping",
    )
    assert bad_type.valid is False
    assert any(f.category == "invalid_arguments_type" for f in bad_type.findings)

    missing = analyze_request(
        session_id="s1",
        agent_id="email-agent",
        tool_name="send_email",
        arguments={"subject": "No recipient"},
    )
    assert missing.valid is False
    assert any(f.category == "missing_required_arguments" for f in missing.findings)
