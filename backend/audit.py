"""SQLite audit logger for AgentShield.

Stores security decisions and actual tool executions in separate tables so
blocked and pending-review operations never produce execution records.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditLogger:
    """Append-only SQLite audit log for decisions and executions."""

    def __init__(self, db_path: str | Path = "agentshield_audit.db") -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_decisions (
                    request_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    matched_policies_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    taints_before_json TEXT NOT NULL,
                    taints_after_json TEXT NOT NULL,
                    evaluation_ms REAL NOT NULL DEFAULT 0.0,
                    created_at TEXT NOT NULL
                )
                """
            )
            cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(security_decisions)").fetchall()
            }
            if "evaluation_ms" not in cols:
                self._conn.execute(
                    "ALTER TABLE security_decisions ADD COLUMN evaluation_ms REAL NOT NULL DEFAULT 0.0"
                )
            if "prev_hash" not in cols:
                self._conn.execute(
                    "ALTER TABLE security_decisions ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"
                )
            if "entry_hash" not in cols:
                self._conn.execute(
                    "ALTER TABLE security_decisions ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"
                )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS execution_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL
                )
                """
            )

    @staticmethod
    def _compute_entry_hash(
        prev_hash: str,
        request_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments_json: str,
        decision: str,
        reason: str,
        created_at: str,
    ) -> str:
        payload = "|".join(
            (
                prev_hash,
                request_id,
                session_id,
                agent_id,
                tool_name,
                arguments_json,
                decision,
                reason,
                created_at,
            )
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def log_decision(
        self,
        *,
        request_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        decision: str,
        reason: str,
        matched_policies: Sequence[str],
        evidence: Sequence[str],
        taints_before: Sequence[str],
        taints_after: Sequence[str],
        evaluation_ms: float = 0.0,
    ) -> None:
        args_json = json.dumps(dict(arguments), sort_keys=True, default=str)
        created_at = _utc_now()
        with self._lock, self._conn:
            last = self._conn.execute(
                "SELECT entry_hash FROM security_decisions ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last and last["entry_hash"] else "GENESIS"
            entry_hash = self._compute_entry_hash(
                prev_hash,
                request_id,
                session_id,
                agent_id,
                tool_name,
                args_json,
                decision,
                reason,
                created_at,
            )
            self._conn.execute(
                """
                INSERT INTO security_decisions (
                    request_id, session_id, agent_id, tool_name, arguments_json,
                    decision, reason, matched_policies_json, evidence_json,
                    taints_before_json, taints_after_json, evaluation_ms, created_at,
                    prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    session_id,
                    agent_id,
                    tool_name,
                    args_json,
                    decision,
                    reason,
                    json.dumps(list(matched_policies)),
                    json.dumps(list(evidence)),
                    json.dumps(sorted(taints_before)),
                    json.dumps(sorted(taints_after)),
                    round(float(evaluation_ms), 3),
                    created_at,
                    prev_hash,
                    entry_hash,
                ),
            )

    def verify_integrity(self) -> bool:
        """Verify the SHA-256 hash chain across all recorded security decisions."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT request_id, session_id, agent_id, tool_name, arguments_json,
                       decision, reason, created_at, prev_hash, entry_hash
                FROM security_decisions
                ORDER BY rowid ASC
                """
            ).fetchall()
        expected_prev = "GENESIS"
        for row in rows:
            if not row["entry_hash"]:
                continue
            if row["prev_hash"] != expected_prev:
                return False
            recomputed = self._compute_entry_hash(
                row["prev_hash"],
                row["request_id"],
                row["session_id"],
                row["agent_id"],
                row["tool_name"],
                row["arguments_json"],
                row["decision"],
                row["reason"],
                row["created_at"],
            )
            if recomputed != row["entry_hash"]:
                return False
            expected_prev = row["entry_hash"]
        return True

    def log_execution(
        self,
        *,
        request_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        status: str,
        started_at: str,
        completed_at: str | None = None,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO execution_logs (
                    request_id, session_id, agent_id, tool_name,
                    status, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    session_id,
                    agent_id,
                    tool_name,
                    status,
                    started_at,
                    completed_at or _utc_now(),
                ),
            )

    def get_decisions(self, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if session_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM security_decisions ORDER BY rowid ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM security_decisions WHERE session_id = ? ORDER BY rowid ASC",
                    (session_id,),
                ).fetchall()
        return [dict(row) for row in rows]

    def get_executions(self, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if session_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM execution_logs ORDER BY id ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM execution_logs WHERE session_id = ? ORDER BY id ASC",
                    (session_id,),
                ).fetchall()
        return [dict(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
