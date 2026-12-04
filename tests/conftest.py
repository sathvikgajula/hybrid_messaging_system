"""Pytest fixtures shared across the suite."""
import os

import pytest

# Production-equivalent default: do NOT enable classical register/messaging.
# Tests that need legacy RSA identities must seed via DB helpers or opt in
# with an explicit fixture — never weaken runtime enforcement for fixtures.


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


@pytest.fixture
def allow_classical_register(monkeypatch):
    """Opt-in classical HTTP /register for a single test (educational path)."""
    monkeypatch.setenv("SEALED_ALLOW_CLASSICAL_REGISTER", "1")
    yield


@pytest.fixture
def allow_classical_messaging(monkeypatch):
    """Opt-in classical↔classical send for a single test (isolated educational)."""
    monkeypatch.setenv("SEALED_EDUCATIONAL_RELAY", "1")
    monkeypatch.setenv("SEALED_ALLOW_CLASSICAL_MESSAGING", "1")
    yield


def seed_classical_account(username, keys=None):
    """Insert a legacy RSA identity directly into the DB (bypasses /register policy).

    Use for migrate / suite-policy tests that need preexisting classical users
    under production-equivalent HTTP cutover.
    """
    import database
    import protocol

    keys = keys or protocol.generate_user_keys(1024, rsa_only=True)
    pubs, sig = protocol.sign_identity_bundle(username, keys)
    ok = database.register_user_db(username, pubs, sig)
    if not ok:
        raise RuntimeError(f"seed_classical_account failed for {username}")
    return keys, pubs, sig
