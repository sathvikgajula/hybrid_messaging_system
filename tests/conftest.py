"""Pytest fixtures shared across the suite."""
import pytest


@pytest.fixture(autouse=True)
def _isolate_rate_limits():
    """Reset process-local limiter state between tests (production limiter stays on)."""
    import server

    server.reset_rate_limits()
    # Production uses monotonic time; tests may inject a FakeClock.
    server._rate_time = __import__("time").monotonic
    yield
    server.reset_rate_limits()
    server._rate_time = __import__("time").monotonic
