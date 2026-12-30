"""Unit tests for backend/security/rate_limiter.py."""

from backend.security.rate_limiter import SlidingWindowRateLimiter


def test_sliding_window_blocks_and_recovers_after_window_expires() -> None:
    clock = [100.0]
    limiter = SlidingWindowRateLimiter(
        max_requests=3,
        window_seconds=60.0,
        tool_limits={},
        time_fn=lambda: clock[0],
    )

    assert limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="read_file") == []
    clock[0] = 110.0
    assert limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="read_file") == []
    clock[0] = 120.0
    assert limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="read_file") == []

    # 4th request inside the 60s window must BLOCK.
    blocked = limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="read_file")
    assert len(blocked) == 1
    assert blocked[0].category == "rate_limit_exceeded"
    assert blocked[0].recommended_action == "BLOCK"
    assert "owasp:LLM10" in blocked[0].evidence

    # Advance past the oldest timestamp (100.0 + 60.0 = 160.0): slot opens!
    clock[0] = 161.0
    assert limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="read_file") == []


def test_per_tool_rate_limit_blocks_send_email_flood() -> None:
    clock = [0.0]
    limiter = SlidingWindowRateLimiter(
        max_requests=100,
        window_seconds=60.0,
        tool_limits={"send_email": 2},
        time_fn=lambda: clock[0],
    )

    assert limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="send_email") == []
    assert limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="send_email") == []

    blocked = limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="send_email")
    assert len(blocked) == 1
    assert blocked[0].category == "tool_rate_limit_exceeded"
    assert blocked[0].recommended_action == "BLOCK"

    # Other tools remain allowed under the global limit.
    assert limiter.check(session_id="s1", agent_id="email-agent-01", tool_name="read_file") == []
