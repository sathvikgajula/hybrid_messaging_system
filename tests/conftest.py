"""Pytest fixtures shared across the suite."""
import os

# Disable relay rate limits for in-process TestClient suites (shared IP).
os.environ.setdefault("SEALED_TESTING", "1")
