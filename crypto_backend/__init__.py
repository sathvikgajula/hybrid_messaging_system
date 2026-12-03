"""Sealed post-quantum cryptographic backend (M03).

This package provides primitives for the upcoming PQ messaging protocol.
It is **not** wired into the networked GUI/relay send path yet — production
messaging remains the hardened classical RSA path until M04+ explicitly
activates a versioned suite.

Backend: pyca ``cryptography`` (see ADR 0003).
"""

from . import aead, kdf, kem, signatures
from .exceptions import (
    AuthenticationFailed,
    CryptoBackendError,
    InvalidKeyMaterial,
    UnsupportedSuite,
)
from .suites import DEFAULT_SUITE_ID, SEALED_PQ_V1, SUITES, Suite, get_suite

__all__ = [
    "AuthenticationFailed",
    "CryptoBackendError",
    "DEFAULT_SUITE_ID",
    "InvalidKeyMaterial",
    "SEALED_PQ_V1",
    "SUITES",
    "Suite",
    "UnsupportedSuite",
    "aead",
    "get_suite",
    "kdf",
    "kem",
    "signatures",
]
