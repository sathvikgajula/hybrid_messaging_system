"""Pytest fixtures shared across the suite."""
import pytest


@pytest.fixture(autouse=True)
def _isolate_rate_limits():
    """Reset process-local limiter state between tests (production limiter stays on)."""
    import server

    server.reset_rate_limits()
    # Controlled clock defaults to wall time; individual tests may override.
    server._rate_time = __import__("time").time
    yield
    server.reset_rate_limits()
    server._rate_time = __import__("time").time
