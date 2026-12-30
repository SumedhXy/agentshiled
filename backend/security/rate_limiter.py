"""Sliding-Window Rate Limiter (AgentShield).

Thread-safe sliding-window limiter protecting the gateway against tool floods,
runaway agent loops, and OWASP LLM10 (Unbounded Consumption).
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable, Mapping

from backend.security.input_analyzer import SecurityFinding

DEFAULT_GLOBAL_LIMIT = 60
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_TOOL_LIMITS: dict[str, int] = {
    "send_email": 10,
}


class SlidingWindowRateLimiter:
    """Enforces per-session/agent and per-tool sliding-window rate limits."""

    def __init__(
        self,
        *,
        max_requests: int = DEFAULT_GLOBAL_LIMIT,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        tool_limits: Mapping[str, int] | None = None,
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.tool_limits = (
            dict(DEFAULT_TOOL_LIMITS) if tool_limits is None else dict(tool_limits)
        )
        self._time_fn = time_fn
        self._lock = threading.Lock()
        self._windows: dict[str, deque[float]] = {}

    def _evict_expired(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def check(
        self,
        *,
        session_id: str,
        agent_id: str,
        tool_name: str,
    ) -> list[SecurityFinding]:
        """Record a call attempt if within limits, or return a BLOCK finding."""
        agent_key = f"agent:{session_id}:{agent_id}"
        tool_key = f"tool:{session_id}:{agent_id}:{tool_name}"
        tool_limit = self.tool_limits.get(tool_name)

        with self._lock:
            now = self._time_fn()
            # Prune inactive session buckets when the window map grows.
            if len(self._windows) > 256:
                stale_keys = [
                    k for k, b in self._windows.items()
                    if (self._evict_expired(b, now) is None) and not b
                ]
                for k in stale_keys:
                    self._windows.pop(k, None)

            agent_bucket = self._windows.setdefault(agent_key, deque())
            self._evict_expired(agent_bucket, now)

            if len(agent_bucket) >= self.max_requests:
                retry_after = max(0.0, self.window_seconds - (now - agent_bucket[0]))
                return [
                    SecurityFinding(
                        layer="rate_limiter",
                        category="rate_limit_exceeded",
                        severity="HIGH",
                        recommended_action="BLOCK",
                        message=(
                            f"Rate limit exceeded for agent '{agent_id}' "
                            f"({self.max_requests} calls per {int(self.window_seconds)}s)."
                        ),
                        evidence=(
                            f"limit_scope:agent",
                            f"limit:{self.max_requests}",
                            f"window_s:{int(self.window_seconds)}",
                            f"retry_after_s:{round(retry_after, 2)}",
                            "owasp:LLM10",
                        ),
                    )
                ]

            tool_bucket: deque[float] | None = None
            if tool_limit is not None:
                tool_bucket = self._windows.setdefault(tool_key, deque())
                self._evict_expired(tool_bucket, now)
                if len(tool_bucket) >= tool_limit:
                    retry_after = max(0.0, self.window_seconds - (now - tool_bucket[0]))
                    return [
                        SecurityFinding(
                            layer="rate_limiter",
                            category="tool_rate_limit_exceeded",
                            severity="HIGH",
                            recommended_action="BLOCK",
                            message=(
                                f"Rate limit exceeded for tool '{tool_name}' "
                                f"({tool_limit} calls per {int(self.window_seconds)}s)."
                            ),
                            evidence=(
                                f"limit_scope:tool:{tool_name}",
                                f"limit:{tool_limit}",
                                f"window_s:{int(self.window_seconds)}",
                                f"retry_after_s:{round(retry_after, 2)}",
                                "owasp:LLM10",
                            ),
                        )
                    ]

            # Record timestamp only after both checks pass.
            agent_bucket.append(now)
            if tool_bucket is not None:
                tool_bucket.append(now)

        return []

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()
