"""ML-DSA purpose-bound relay authentication (PQC-M05-02 / #15).

Distinct from classical ``sealed-auth-v1`` (RSA). A PQ identity must authenticate
with ML-DSA; classical RSA auth cannot authorize a PQ account (no silent
downgrade).

``sealed-pq-auth-v2`` additionally binds canonical operation parameters so
purpose separation alone cannot authorize mutated request fields.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any

from Crypto.Random import get_random_bytes

import protocol
from crypto_backend import SEALED_PQ_V1, signatures
from crypto_backend.exceptions import AuthenticationFailed, InvalidKeyMaterial

AUTH_PREFIX = "sealed-pq-auth-v2"
SUITE_ID = SEALED_PQ_V1.suite_id


def sig_context(purpose: str) -> bytes:
    """ML-DSA context: purpose-bound per CRYPTOGRAPHIC_SPEC (`auth/<purpose>`)."""
    if purpose not in protocol.AUTH_PURPOSES:
        raise ValueError(f"Unknown auth purpose: {purpose}")
    return f"auth/{purpose}".encode("utf-8")


def params_digest(params: dict | None) -> str:
    """SHA-256 of canonical JSON params, or 'none' when unbound."""
    if not params:
        return "none"
    if not isinstance(params, dict):
        raise ValueError("auth params must be a dict")
    blob = json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def auth_transcript(
    purpose: str,
    username: str,
    timestamp: int,
    nonce: str,
    params: dict | None = None,
) -> bytes:
    if purpose not in protocol.AUTH_PURPOSES:
        raise ValueError(f"Unknown auth purpose: {purpose}")
    username = protocol.normalize_username(username)
    digest = params_digest(params)
    return (
        f"{AUTH_PREFIX}|{SUITE_ID}|{purpose}|{username}|{int(timestamp)}|{nonce}|{digest}"
    ).encode("utf-8")


def auth_payload(
    username: str,
    sig_secret_seed: bytes,
    *,
    purpose: str = "inbox",
    params: dict | None = None,
) -> dict[str, Any]:
    username = protocol.normalize_username(username)
    if purpose not in protocol.AUTH_PURPOSES:
        raise ValueError(f"Unknown auth purpose: {purpose}")
    if params is None and purpose == "inbox":
        params = {"after_id": 0}
    timestamp = int(time.time())
    nonce = get_random_bytes(16).hex()
    transcript = auth_transcript(purpose, username, timestamp, nonce, params=params)
    signature = signatures.sign(
        sig_secret_seed, transcript, context=sig_context(purpose), suite_id=SUITE_ID
    )
    out = {
        "username": username,
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": base64.b64encode(signature).decode("ascii"),
        "purpose": purpose,
        "suite": SUITE_ID,
        "auth": AUTH_PREFIX,
    }
    if params:
        out.update(params)
    return out


def verify_auth(
    username: str,
    timestamp: int,
    nonce: str,
    signature_b64: str,
    sig_public: bytes,
    *,
    purpose: str = "inbox",
    params: dict | None = None,
) -> bool:
    try:
        if params is None and purpose == "inbox":
            params = {"after_id": 0}
        username = protocol.normalize_username(username)
        transcript = auth_transcript(
            purpose, username, timestamp, nonce, params=params
        )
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
