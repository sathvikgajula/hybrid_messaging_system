"""ML-DSA purpose-bound relay authentication (PQC-M05-02 / #15).

Distinct from classical ``sealed-auth-v1`` (RSA). A PQ identity must authenticate
with ML-DSA; classical RSA auth cannot authorize a PQ account (no silent
downgrade).
"""
from __future__ import annotations

import base64
import time
from typing import Any

from Crypto.Random import get_random_bytes

import protocol
from crypto_backend import SEALED_PQ_V1, signatures
from crypto_backend.exceptions import AuthenticationFailed, InvalidKeyMaterial

AUTH_PREFIX = "sealed-pq-auth-v1"
SUITE_ID = SEALED_PQ_V1.suite_id


def sig_context(purpose: str) -> bytes:
    """ML-DSA context: purpose-bound per CRYPTOGRAPHIC_SPEC (`auth/<purpose>`)."""
    if purpose not in protocol.AUTH_PURPOSES:
        raise ValueError(f"Unknown auth purpose: {purpose}")
    return f"auth/{purpose}".encode("utf-8")


def auth_transcript(purpose: str, username: str, timestamp: int, nonce: str) -> bytes:
    if purpose not in protocol.AUTH_PURPOSES:
        raise ValueError(f"Unknown auth purpose: {purpose}")
    username = protocol.normalize_username(username)
    return (
        f"{AUTH_PREFIX}|{SUITE_ID}|{purpose}|{username}|{int(timestamp)}|{nonce}"
    ).encode("utf-8")


def auth_payload(
    username: str,
    sig_secret_seed: bytes,
    *,
    purpose: str = "inbox",
) -> dict[str, Any]:
    username = protocol.normalize_username(username)
    if purpose not in protocol.AUTH_PURPOSES:
        raise ValueError(f"Unknown auth purpose: {purpose}")
    timestamp = int(time.time())
    nonce = get_random_bytes(16).hex()
    transcript = auth_transcript(purpose, username, timestamp, nonce)
    signature = signatures.sign(
        sig_secret_seed, transcript, context=sig_context(purpose), suite_id=SUITE_ID
    )
    return {
        "username": username,
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": base64.b64encode(signature).decode("ascii"),
        "purpose": purpose,
        "suite": SUITE_ID,
        "auth": AUTH_PREFIX,
    }


def verify_auth(
    username: str,
    timestamp: int,
    nonce: str,
    signature_b64: str,
    sig_public: bytes,
    *,
    purpose: str = "inbox",
) -> bool:
    try:
        username = protocol.normalize_username(username)
        transcript = auth_transcript(purpose, username, timestamp, nonce)
        if abs(int(time.time()) - int(timestamp)) > protocol.AUTH_WINDOW_SECONDS:
            return False
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128):
            return False
        signature = base64.b64decode(signature_b64, validate=True)
        if len(signature) != SEALED_PQ_V1.sig_signature_bytes:
            return False
        if len(sig_public) != SEALED_PQ_V1.sig_public_bytes:
            return False
        signatures.verify(
            sig_public,
            signature,
            transcript,
            context=sig_context(purpose),
            suite_id=SUITE_ID,
        )
        return True
    except (ValueError, TypeError, AuthenticationFailed, InvalidKeyMaterial):
        return False


def is_pq_public_keys(public_keys: dict) -> bool:
    return isinstance(public_keys, dict) and public_keys.get("suite") == SUITE_ID
