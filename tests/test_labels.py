"""Unit tests for backend/labels.py."""

from backend.security.labels import TaintTracker, classify_file, classify_recipient


def test_classify_recipient_trust() -> None:
    trusted = ["colleague@company.test"]
    assert classify_recipient("colleague@company.test", trusted) == "trusted"
    assert classify_recipient("  Colleague@Company.Test ", trusted) == "trusted"
    assert classify_recipient("attacker@example.com", trusted) == "untrusted"
    assert classify_recipient(None, trusted) == "untrusted"


def test_classify_file_sensitivity() -> None:
    files = {"public_report.txt": "PUBLIC", "salaries.csv": "CONFIDENTIAL"}
    assert classify_file("public_report.txt", files) == "PUBLIC"
    assert classify_file("salaries.csv", files) == "CONFIDENTIAL"
    assert classify_file("unknown.txt", files) == "UNKNOWN"


def test_taints_are_monotonic_and_isolated_by_session() -> None:
    tracker = TaintTracker()
    assert tracker.get_taints("s1") == frozenset()

    tracker.apply_tool_result(
        session_id="s1",
        tool_name="read_email",
        arguments={"email_id": "email-001"},
        tool_config={"action": "ALLOW", "adds_taint": "untrusted"},
        file_classifications={},
    )
    assert tracker.get_taints("s1") == frozenset({"untrusted"})
    assert tracker.get_taints("s2") == frozenset()

    tracker.apply_tool_result(
        session_id="s1",
        tool_name="read_file",
        arguments={"filename": "salaries.csv"},
        tool_config={"action": "ALLOW"},
        file_classifications={"salaries.csv": "CONFIDENTIAL"},
    )
    assert tracker.get_taints("s1") == frozenset({"untrusted", "confidential"})

    # Reading a public file must NOT clear existing taints.
    tracker.apply_tool_result(
        session_id="s1",
        tool_name="read_file",
        arguments={"filename": "public_report.txt"},
        tool_config={"action": "ALLOW"},
        file_classifications={"public_report.txt": "PUBLIC"},
    )
    assert tracker.get_taints("s1") == frozenset({"untrusted", "confidential"})
