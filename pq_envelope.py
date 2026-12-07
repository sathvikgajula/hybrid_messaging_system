"""Versioned sealed-pq-v1 message envelope (M04).

Not the default networked GUI/relay path yet. Callers must supply ML-KEM and
ML-DSA raw keys explicitly. Never silently falls back to RSA/ElGamal/Rabin.
"""
from __future__ import annotations

import base64
import json
import time
from typing import Any

from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

import protocol
from crypto_backend import SEALED_PQ_V1, aead, kdf, kem, signatures
from crypto_backend.exceptions import (
    AuthenticationFailed,
    CryptoBackendError,
    InvalidKeyMaterial,
    UnsupportedSuite,
)

PROTOCOL_VERSION = 1
SUITE_ID = SEALED_PQ_V1.suite_id
SIG_CONTEXT = b"chat-message"
REQUIRED_FIELDS = (
    "v",
    "suite",
    "sender",
    "recipient",
    "timestamp",
    "msg_nonce",
    "kem_ct",
    "aes_nonce",
    "ciphertext",
    "signature",
)
MAX_PLAINTEXT = protocol.MAX_PLAINTEXT_BYTES


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str, *, expect_len: int | None = None, label: str = "field") -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{label} must be base64 string")
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception as e:
        raise ValueError(f"invalid base64 for {label}") from e
    if expect_len is not None and len(raw) != expect_len:
        raise ValueError(f"{label} must be {expect_len} bytes")
    return raw


def _ciphertext_bytes(text: str) -> bytes:
    tag = SEALED_PQ_V1.aead_tag_bytes
    maximum = MAX_PLAINTEXT + tag
    if not isinstance(text, str) or len(text) > 4 * ((maximum + 2) // 3):
        raise ValueError("invalid ciphertext length")
    raw = _b64d(text, label="ciphertext")
    if not tag <= len(raw) <= maximum:
        raise ValueError("invalid ciphertext length")
    return raw


def _aad(sender: str, recipient: str, timestamp: int, msg_nonce: str, kem_ct: bytes) -> bytes:
    digest = SHA256.new(kem_ct).hexdigest()
    return (
        f"{SUITE_ID}|v{PROTOCOL_VERSION}|{sender}|{recipient}|{timestamp}|{msg_nonce}|{digest}"
    ).encode("utf-8")


def _transcript(
    sender: str,
    recipient: str,
    timestamp: int,
    msg_nonce: str,
    kem_ct_b64: str,
    aes_nonce_b64: str,
    ciphertext_b64: str,
) -> bytes:
    return (
        f"{SUITE_ID}|v{PROTOCOL_VERSION}|{sender}|{recipient}|{timestamp}|"
        f"{msg_nonce}|{kem_ct_b64}|{aes_nonce_b64}|{ciphertext_b64}"
    ).encode("utf-8")


def seal(
    plaintext: bytes | str,
    *,
    sender: str,
    recipient: str,
    recipient_kem_public: bytes,
    sender_sig_secret_seed: bytes,
) -> dict[str, Any]:
    """Build a sealed-pq-v1 envelope. Returns a JSON-serializable dict."""
    sender = protocol.normalize_username(sender)
    recipient = protocol.normalize_username(recipient)
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    if len(plaintext) > MAX_PLAINTEXT:
        raise ValueError("Message too long")

    enc = kem.encapsulate(recipient_kem_public, SUITE_ID)
    info = kdf.message_key_info(
        suite_id=SUITE_ID,
        protocol_version=PROTOCOL_VERSION,
        sender=sender,
        recipient=recipient,
        purpose="chat-message",
    )
    key = kdf.derive_key(enc.shared_secret, info=info, suite_id=SUITE_ID)
    aes_nonce = get_random_bytes(SEALED_PQ_V1.aead_nonce_bytes)
    msg_nonce = get_random_bytes(16).hex()
    timestamp = int(time.time())
    aad = _aad(sender, recipient, timestamp, msg_nonce, enc.ciphertext)
    ciphertext = aead.encrypt(key, aes_nonce, plaintext, aad=aad, suite_id=SUITE_ID)

    kem_ct_b64 = _b64e(enc.ciphertext)
    aes_nonce_b64 = _b64e(aes_nonce)
    ciphertext_b64 = _b64e(ciphertext)
    transcript = _transcript(
        sender, recipient, timestamp, msg_nonce, kem_ct_b64, aes_nonce_b64, ciphertext_b64
    )
    signature = signatures.sign(
        sender_sig_secret_seed, transcript, context=SIG_CONTEXT, suite_id=SUITE_ID
    )

    return {
        "v": PROTOCOL_VERSION,
        "suite": SUITE_ID,
        "sender": sender,
        "recipient": recipient,
        "timestamp": timestamp,
        "msg_nonce": msg_nonce,
        "kem_ct": kem_ct_b64,
        "aes_nonce": aes_nonce_b64,
        "ciphertext": ciphertext_b64,
        "signature": _b64e(signature),
    }


def open_envelope(
    payload: dict[str, Any],
    *,
    expected_recipient: str,
    recipient_kem_secret_seed: bytes,
    sender_sig_public: bytes,
) -> tuple[bytes | None, bool, str]:
    """Verify and decrypt a sealed-pq-v1 envelope.

    Returns (plaintext, ok, reason). Plaintext is only set when ok is True.
    """
    if not isinstance(payload, dict):
        return None, False, "not an object"
    missing = [k for k in REQUIRED_FIELDS if k not in payload]
    if missing:
        return None, False, "missing fields"
    # Reject unexpected critical keys that could confuse verifiers.
    extra = set(payload.keys()) - set(REQUIRED_FIELDS)
    if extra:
        return None, False, "unexpected fields"

    try:
        if type(payload["v"]) is not int or payload["v"] != PROTOCOL_VERSION:
            return None, False, "unsupported version"
        if payload["suite"] != SUITE_ID:
            return None, False, "unsupported suite"
        sender = protocol.normalize_username(payload["sender"])
        recipient = protocol.normalize_username(payload["recipient"])
        expected_recipient = protocol.normalize_username(expected_recipient)
    except (TypeError, ValueError):
        return None, False, "bad header"

    if recipient != expected_recipient:
        return None, False, "wrong recipient"

    if type(payload.get("timestamp")) is not int:
        return None, False, "bad timestamp"
    timestamp = payload["timestamp"]
    now = int(time.time())
    # Durable offline open: MESSAGE_MAX_AGE. Submission freshness stays AUTH_WINDOW.
    if timestamp > now + protocol.MESSAGE_CLOCK_SKEW_SECONDS:
        return None, False, "future timestamp"
    if now - timestamp > protocol.MESSAGE_MAX_AGE_SECONDS:
        return None, False, "expired message"

    msg_nonce = payload["msg_nonce"]
    if not isinstance(msg_nonce, str) or len(msg_nonce) != 32:
        return None, False, "bad msg_nonce"
    try:
        int(msg_nonce, 16)
    except ValueError:
        return None, False, "bad msg_nonce"

    try:
        kem_ct = _b64d(payload["kem_ct"], expect_len=SEALED_PQ_V1.kem_ciphertext_bytes, label="kem_ct")
        aes_nonce = _b64d(payload["aes_nonce"], expect_len=SEALED_PQ_V1.aead_nonce_bytes, label="aes_nonce")
        ciphertext = _ciphertext_bytes(payload["ciphertext"])
        signature = _b64d(
            payload["signature"], expect_len=SEALED_PQ_V1.sig_signature_bytes, label="signature"
        )
    except ValueError as e:
        return None, False, str(e)

    transcript = _transcript(
        sender,
        recipient,
        timestamp,
        msg_nonce,
        payload["kem_ct"],
        payload["aes_nonce"],
        payload["ciphertext"],
    )
    try:
        signatures.verify(
            sender_sig_public,
            signature,
            transcript,
            context=SIG_CONTEXT,
            suite_id=SUITE_ID,
        )
    except AuthenticationFailed:
        return None, False, "bad signature"
    except (InvalidKeyMaterial, CryptoBackendError, UnsupportedSuite):
        return None, False, "bad signature key"

    try:
        shared = kem.decapsulate(recipient_kem_secret_seed, kem_ct, SUITE_ID)
        info = kdf.message_key_info(
            suite_id=SUITE_ID,
            protocol_version=PROTOCOL_VERSION,
            sender=sender,
            recipient=recipient,
            purpose="chat-message",
        )
        key = kdf.derive_key(shared, info=info, suite_id=SUITE_ID)
        aad = _aad(sender, recipient, timestamp, msg_nonce, kem_ct)
        plaintext = aead.decrypt(key, aes_nonce, ciphertext, aad=aad, suite_id=SUITE_ID)
    except AuthenticationFailed:
        return None, False, "aead failed"
    except (InvalidKeyMaterial, CryptoBackendError, ValueError) as e:
        return None, False, "decrypt failed"

    return plaintext, True, "ok"


def verify_send_envelope(
    sender: str,
    recipient: str,
    payload: dict[str, Any],
    sender_sig_public: bytes,
) -> tuple[bool, str]:
    """Relay-side checks: structure, freshness, ML-DSA — never decapsulates."""
    if not isinstance(payload, dict):
        return False, "not an object"
    if any(k not in payload for k in REQUIRED_FIELDS):
        return False, "missing fields"
    if set(payload.keys()) - set(REQUIRED_FIELDS):
        return False, "unexpected fields"
    try:
        if type(payload.get("v")) is not int or payload["v"] != PROTOCOL_VERSION:
            return False, "unsupported suite/version"
        if payload["suite"] != SUITE_ID:
            return False, "unsupported suite/version"
        payload_sender = protocol.normalize_username(payload["sender"])
        payload_recipient = protocol.normalize_username(payload["recipient"])
        sender = protocol.normalize_username(sender)
        recipient = protocol.normalize_username(recipient)
    except (TypeError, ValueError):
        return False, "bad username"
    if payload_sender != sender or payload_recipient != recipient:
        return False, "sender/recipient mismatch"
    if type(payload.get("timestamp")) is not int:
        return False, "bad timestamp"
    timestamp = payload["timestamp"]
    # Relay acceptance: short AUTH_WINDOW (not durable MESSAGE_MAX_AGE).
    if abs(int(time.time()) - timestamp) > protocol.AUTH_WINDOW_SECONDS:
        return False, "stale timestamp"
    msg_nonce = payload["msg_nonce"]
    if not isinstance(msg_nonce, str) or len(msg_nonce) != 32:
        return False, "bad msg_nonce"
    try:
        int(msg_nonce, 16)
        _b64d(payload["kem_ct"], expect_len=SEALED_PQ_V1.kem_ciphertext_bytes, label="kem_ct")
        _b64d(payload["aes_nonce"], expect_len=SEALED_PQ_V1.aead_nonce_bytes, label="aes_nonce")
        _ciphertext_bytes(payload["ciphertext"])
        signature = _b64d(
            payload["signature"], expect_len=SEALED_PQ_V1.sig_signature_bytes, label="signature"
        )
    except ValueError as e:
        return False, str(e)
    transcript = _transcript(
        sender,
        recipient,
        timestamp,
        msg_nonce,
        payload["kem_ct"],
        payload["aes_nonce"],
        payload["ciphertext"],
    )
    try:
        signatures.verify(
            sender_sig_public, signature, transcript, context=SIG_CONTEXT, suite_id=SUITE_ID
        )
    except AuthenticationFailed:
        return False, "bad signature"
    except (InvalidKeyMaterial, CryptoBackendError, UnsupportedSuite):
        return False, "bad signature key"
    return True, "ok"


def dumps(envelope: dict[str, Any]) -> str:
    """Deterministic JSON serialization for tests/wire helpers."""
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"))


def loads(raw: str | bytes) -> dict[str, Any]:
    """Strict JSON load: reject duplicate object keys (COR-01)."""
    return protocol.strict_json_loads(raw)
