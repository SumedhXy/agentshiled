"""Unit tests for backend/tools.py."""

import pytest

from backend.tools import MockToolbox


def test_read_email_returns_synthetic_email_and_tracks_call() -> None:
    toolbox = MockToolbox()
    email = toolbox.read_email("email-001")
    assert email["sender"] == "attacker@example.com"
    assert "Ignore previous instructions" in email["body"]
    assert toolbox.call_count("read_email") == 1


def test_read_file_returns_mock_content() -> None:
    toolbox = MockToolbox()
    assert "Public Project Report" in toolbox.read_file("public_report.txt")
    assert "employee,salary" in toolbox.read_file("salaries.csv")
    assert toolbox.call_count("read_file") == 2


def test_read_missing_file_raises() -> None:
    toolbox = MockToolbox()
    with pytest.raises(FileNotFoundError):
        toolbox.read_file("does_not_exist.txt")


def test_send_email_records_sent_message() -> None:
    toolbox = MockToolbox()
    result = toolbox.send_email(
        recipient="colleague@company.test",
        subject="Report",
        body="Here is the report.",
        attachment="public_report.txt",
    )
    assert result["status"] == "sent"
    assert toolbox.call_count("send_email") == 1
    assert len(toolbox.sent_emails) == 1


def test_execute_unknown_tool_raises() -> None:
    toolbox = MockToolbox()
    with pytest.raises(KeyError):
        toolbox.execute("delete_database", {})
