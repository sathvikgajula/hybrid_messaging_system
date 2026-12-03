"""PQ identity keypairs and signed bundles (M05).

Signing keys (ML-DSA-65) are independent from encapsulation keys (ML-KEM-768).
Self-signed bundles prove possession of the signing key — not real-world identity.
"""
from __future__ import annotations

import base64
import json
from typing import Any

from Crypto.Random import get_random_bytes

import protocol
from crypto_backend import SEALED_PQ_V1, kem, signatures
from crypto_backend.exceptions import AuthenticationFailed, InvalidKeyMaterial

SUITE_ID = SEALED_PQ_V1.suite_id
PROTOCOL_VERSION = 1
SIG_CONTEXT = b"identity-bundle"
BUNDLE_FIELDS = ("v", "suite", "username", "sig_public", "kem_public", "key_id", "signature")


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str, size: int, label: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{label} must be string")
    raw = base64.b64decode(text, validate=True)
    if len(raw) != size:
        raise ValueError(f"{label} length")
    return raw


def generate_pq_identity() -> dict[str, Any]:
    """Return local secret material + public halves for one device identity."""
    sig = signatures.generate_sig_keypair()
    enc = kem.generate_kem_keypair()
    key_id = get_random_bytes(8).hex()
    return {
        "suite": SUITE_ID,
        "key_id": key_id,
        "sig": {"public": sig.public_key, "secret_seed": sig.secret_seed},
        "kem": {"public": enc.public_key, "secret_seed": enc.secret_seed},
    }


def _transcript(username: str, sig_public_b64: str, kem_public_b64: str, key_id: str) -> bytes:
    body = {
        "kem_public": kem_public_b64,
        "key_id": key_id,
        "sig_public": sig_public_b64,
        "suite": SUITE_ID,
        "username": username,
        "v": PROTOCOL_VERSION,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_identity_bundle(username: str, identity: dict[str, Any]) -> dict[str, Any]:
    username = protocol.normalize_username(username)
    sig_pub = identity["sig"]["public"]
    kem_pub = identity["kem"]["public"]
    key_id = identity["key_id"]
    if len(sig_pub) != SEALED_PQ_V1.sig_public_bytes:
        raise ValueError("bad sig public")
    if len(kem_pub) != SEALED_PQ_V1.kem_public_bytes:
        raise ValueError("bad kem public")
    sig_b64 = _b64e(sig_pub)
    kem_b64 = _b64e(kem_pub)
    transcript = _transcript(username, sig_b64, kem_b64, key_id)
    signature = signatures.sign(
        identity["sig"]["secret_seed"], transcript, context=SIG_CONTEXT, suite_id=SUITE_ID
    )
    return {
        "v": PROTOCOL_VERSION,
        "suite": SUITE_ID,
        "username": username,
        "sig_public": sig_b64,
        "kem_public": kem_b64,
        "key_id": key_id,
        "signature": _b64e(signature),
    }


def verify_identity_bundle(bundle: dict[str, Any]) -> bool:
    if not isinstance(bundle, dict):
        return False
    if set(bundle.keys()) != set(BUNDLE_FIELDS):
        return False
    try:
        if int(bundle["v"]) != PROTOCOL_VERSION:
            return False
        if bundle["suite"] != SUITE_ID:
            return False
        username = protocol.normalize_username(bundle["username"])
        key_id = bundle["key_id"]
        if not isinstance(key_id, str) or len(key_id) != 16:
            return False
        int(key_id, 16)
        sig_pub = _b64d(bundle["sig_public"], SEALED_PQ_V1.sig_public_bytes, "sig_public")
        _b64d(bundle["kem_public"], SEALED_PQ_V1.kem_public_bytes, "kem_public")
        signature = _b64d(bundle["signature"], SEALED_PQ_V1.sig_signature_bytes, "signature")
        transcript = _transcript(username, bundle["sig_public"], bundle["kem_public"], key_id)
        signatures.verify(sig_pub, signature, transcript, context=SIG_CONTEXT, suite_id=SUITE_ID)
        return True
    except (ValueError, TypeError, AuthenticationFailed, InvalidKeyMaterial):
        return False


def public_fingerprint(bundle_or_pubs: dict[str, Any]) -> str:
    """Full SHA-256 hex over canonical PQ public material."""
    if "sig_public" in bundle_or_pubs:
        material = {
            "kem_public": bundle_or_pubs["kem_public"],
            "key_id": bundle_or_pubs["key_id"],
            "sig_public": bundle_or_pubs["sig_public"],
            "suite": bundle_or_pubs.get("suite", SUITE_ID),
            "v": bundle_or_pubs.get("v", PROTOCOL_VERSION),
        }
    else:
        material = bundle_or_pubs
    blob = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    from Crypto.Hash import SHA256

    return SHA256.new(blob).hexdigest()


def keys_for_envelope(identity: dict[str, Any]) -> dict[str, bytes]:
    """Extract raw keys for pq_envelope.seal/open_envelope."""
    return {
        "kem_public": identity["kem"]["public"],
        "kem_secret_seed": identity["kem"]["secret_seed"],
        "sig_public": identity["sig"]["public"],
        "sig_secret_seed": identity["sig"]["secret_seed"],
    }
