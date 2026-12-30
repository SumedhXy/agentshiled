"""Backend-assigned trust, sensitivity, and session taint tracking.

The agent never sets trust or sensitivity labels. Only the backend computes
them from policy configuration and observed tool executions. Once a session
acquires a taint label, it stays tainted for the lifetime of the session.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

SENSITIVE_CLASSIFICATIONS = frozenset({"CONFIDENTIAL", "RESTRICTED"})


def normalize_email(address: str) -> str:
    """Normalize an email address for trusted-recipient comparisons."""
    return address.strip().lower()


def classify_recipient(
    recipient: str | None,
    trusted_recipients: Iterable[str],
) -> str:
    """Classify an email recipient as 'trusted' or 'untrusted'."""
    if not recipient or not isinstance(recipient, str):
        return "untrusted"
    trusted = {normalize_email(addr) for addr in trusted_recipients}
    return "trusted" if normalize_email(recipient) in trusted else "untrusted"


def classify_file(
    filename: str | None,
    file_classifications: Mapping[str, str],
) -> str:
    """Classify a file sensitivity label using backend policy mappings."""
    if not filename or not isinstance(filename, str):
        return "UNKNOWN"
    raw = file_classifications.get(filename)
    if raw is None:
        return "UNKNOWN"
    return str(raw).strip().upper()


class TaintTracker:
    """Tracks monotonic per-session taint labels."""

    def __init__(self) -> None:
        self._sessions: dict[str, set[str]] = {}

    def get_taints(self, session_id: str) -> frozenset[str]:
        """Return an immutable snapshot of taint labels for a session."""
        return frozenset(self._sessions.get(session_id, set()))

    def add_taint(self, session_id: str, taint: str) -> frozenset[str]:
        """Add a taint label to a session. Taints are never removed."""
        label = taint.strip().lower()
        if not label:
            raise ValueError("Taint label must not be empty.")
        self._sessions.setdefault(session_id, set()).add(label)
        return self.get_taints(session_id)

    def apply_tool_result(
        self,
        session_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        tool_config: Mapping[str, Any],
        file_classifications: Mapping[str, str],
    ) -> frozenset[str]:
        """Assign backend taints after a tool executes successfully."""
        adds_taint = tool_config.get("adds_taint")
        if isinstance(adds_taint, str) and adds_taint.strip():
            self.add_taint(session_id, adds_taint)

        if tool_name == "read_file":
            sensitivity = classify_file(arguments.get("filename"), file_classifications)
            if sensitivity in SENSITIVE_CLASSIFICATIONS:
                self.add_taint(session_id, "confidential")

        return self.get_taints(session_id)
