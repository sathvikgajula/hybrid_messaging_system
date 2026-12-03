"""Pytest fixtures shared across the suite."""
import os

import pytest

# Process-wide for setUpClass classical migrate fixtures. Production relays leave
# this unset (COR-08 refuses classical /register). Cutover tests clear it.
os.environ.setdefault("SEALED_ALLOW_CLASSICAL_REGISTER", "1")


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
