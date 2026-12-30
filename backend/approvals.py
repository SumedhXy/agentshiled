"""Approval Token Manager for REVIEW decisions (AgentShield).

Provides single-use, expiring approval tokens bound to the exact
(session_id, agent_id, tool_name, arguments) payload so REVIEW decisions can
execute safely only after explicit human approval.

Rules:
- Only REVIEW decisions may create approval requests (never BLOCK).
- Tokens are cryptographically random, single-use, and expire after TTL.
- Any mismatch in session, agent, tool, or arguments fails closed.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED", "CONSUMED", "EXPIRED"]

DEFAULT_TTL_SECONDS = 300


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_arguments_hash(arguments: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash of normalized tool arguments."""
    canonical = json.dumps(dict(arguments), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class ApprovalRecord:
    """Tracks the lifecycle of a human approval request for a REVIEW call."""

    request_id: str
    decision_id: str
    session_id: str
    agent_id: str
    tool_name: str
    arguments_hash: str
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    token_hash: str | None = None


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ApprovalManager:
    """In-memory single-use approval token store bound to exact request payloads."""

    def __init__(self, *, default_ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        self.default_ttl_seconds = default_ttl_seconds
        self._lock = threading.RLock()
        self._by_request: dict[str, ApprovalRecord] = {}
        self._by_token_hash: dict[str, ApprovalRecord] = {}

    def create_pending(
        self,
        *,
        request_id: str,
        decision_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        ttl_seconds: int | None = None,
    ) -> ApprovalRecord:
        now = _utc_now()
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        record = ApprovalRecord(
            request_id=request_id,
            decision_id=decision_id,
            session_id=session_id,
            agent_id=agent_id,
            tool_name=tool_name,
            arguments_hash=compute_arguments_hash(arguments),
            status="PENDING",
            created_at=now,
            expires_at=now + timedelta(seconds=ttl),
        )
        with self._lock:
            self._by_request[request_id] = record
        return record

    def approve(self, request_id: str, *, reviewed_by: str) -> str:
        """Approve a pending REVIEW request and return a single-use token."""
        with self._lock:
            record = self._by_request.get(request_id)
            if record is None:
                raise KeyError(f"Approval request not found: {request_id}")
            if record.status != "PENDING":
                raise ValueError(f"Approval request {request_id} is not pending (status={record.status}).")
            if _utc_now() >= record.expires_at:
                record.status = "EXPIRED"
                raise ValueError(f"Approval request {request_id} has expired.")
            if not reviewed_by or not reviewed_by.strip():
                raise ValueError("reviewed_by must be a non-empty reviewer identity.")

            raw_token = secrets.token_urlsafe(24)
            token_hash = _hash_token(raw_token)
            record.status = "APPROVED"
            record.reviewed_by = reviewed_by.strip()
            record.reviewed_at = _utc_now()
            record.token_hash = token_hash
            self._by_token_hash[token_hash] = record
            return raw_token

    def reject(self, request_id: str, *, reviewed_by: str) -> ApprovalRecord:
        """Reject a pending REVIEW request."""
        with self._lock:
            record = self._by_request.get(request_id)
            if record is None:
                raise KeyError(f"Approval request not found: {request_id}")
            if record.status != "PENDING":
                raise ValueError(f"Approval request {request_id} is not pending (status={record.status}).")
            record.status = "REJECTED"
            record.reviewed_by = reviewed_by.strip()
            record.reviewed_at = _utc_now()
            return record

    def consume_token(
        self,
        *,
        token: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> ApprovalRecord | None:
        """Validate and consume a single-use token if it matches the exact request.

        Returns the consumed ApprovalRecord on success, or None on any failure.
        """
        if not token or not isinstance(token, str):
            return None

        with self._lock:
            record = self._by_token_hash.get(_hash_token(token))
            if record is None or record.status != "APPROVED":
                return None

            if _utc_now() >= record.expires_at:
                record.status = "EXPIRED"
                return None

            if (
                record.session_id != session_id
                or record.agent_id != agent_id
                or record.tool_name != tool_name
                or record.arguments_hash != compute_arguments_hash(arguments)
            ):
                return None

            record.status = "CONSUMED"
            return record

    def get_record(self, request_id: str) -> ApprovalRecord | None:
        return self._by_request.get(request_id)

    def list_pending(self) -> list[ApprovalRecord]:
        now = _utc_now()
        result: list[ApprovalRecord] = []
        for record in self._by_request.values():
            if record.status == "PENDING" and now < record.expires_at:
                result.append(record)
        return result
