"""Client-side PQ identity helpers for GUI/CLI activation (M07).

Serializes PQ secrets for keyfile JSON, builds relay auth, and seals/opens
envelopes without silent classical↔PQ downgrade.
"""
from __future__ import annotations

import base64
import os
from typing import Any

import pq_auth
import pq_envelope
import pq_identity
import protocol

SUITE_PQ = pq_identity.SUITE_ID
DEFAULT_SUITE_ENV = "SEALED_DEFAULT_SUITE"  # legacy; does not authorize messaging
ALLOW_CLASSICAL_SIGNUP_ENV = "SEALED_ALLOW_CLASSICAL_SIGNUP"
ALLOW_CLASSICAL_MESSAGING_ENV = "SEALED_ALLOW_CLASSICAL_MESSAGING"
EDUCATIONAL_RELAY_ENV = "SEALED_EDUCATIONAL_RELAY"
MIGRATE_REQUIRED = "migrate_required"


def classical_signup_allowed() -> bool:
    """Educational account minting only — not operational messaging (COR-08)."""
    return (os.environ.get(ALLOW_CLASSICAL_SIGNUP_ENV) or "").strip() == "1"


def classical_messaging_allowed() -> bool:
    """Isolated educational classical↔classical send (COR-08).

    Requires both ``SEALED_ALLOW_CLASSICAL_MESSAGING=1`` and
    ``SEALED_EDUCATIONAL_RELAY=1``. Signup/register allows alone never enable
    messaging. Production leaves both unset.
    """
    return (
        (os.environ.get(ALLOW_CLASSICAL_MESSAGING_ENV) or "").strip() == "1"
        and (os.environ.get(EDUCATIONAL_RELAY_ENV) or "").strip() == "1"
    )


def default_suite_id() -> str:
    """New operational accounts always mint sealed-pq-v1 (COR-08).

    Classical RSA signup requires ``SEALED_ALLOW_CLASSICAL_SIGNUP=1``.
    ``SEALED_DEFAULT_SUITE=rsa`` alone is not sufficient and never enables
    ordinary classical messaging.
    """
    if classical_signup_allowed():
        raw = (os.environ.get(DEFAULT_SUITE_ENV) or "rsa").strip().lower()
        if raw in ("rsa", "classical", "sealed-classical-rsa"):
            return "rsa"
    return SUITE_PQ


def require_pq_operational_keys(keys: dict | None, *, context: str = "operation") -> str | None:
    """Return an error string if keys are not PQ for ordinary operational messaging."""
    if is_pq_keys(keys):
        return None
    if classical_messaging_allowed():
        return None
    return (
        f"{context} requires a sealed-pq-v1 identity. "
        "Use Migrate to PQ for existing RSA accounts. "
        f"Educational relays need {EDUCATIONAL_RELAY_ENV}=1 and "
        f"{ALLOW_CLASSICAL_MESSAGING_ENV}=1 (separate data directory)."
    )


def is_pq_keys(keys: dict | None) -> bool:
    return isinstance(keys, dict) and keys.get("suite") == SUITE_PQ


def is_pq_public_keys(pubs: dict | None) -> bool:
    return pq_auth.is_pq_public_keys(pubs or {})


def serialize_keys_for_keyfile(keys: dict) -> dict:
    """Return a JSON-safe copy of local keys (PQ seeds as base64)."""
    if not is_pq_keys(keys):
        return keys
    return {
        "suite": SUITE_PQ,
        "key_id": keys["key_id"],
        "sig": {
            "public": base64.b64encode(keys["sig"]["public"]).decode("ascii"),
            "secret_seed": base64.b64encode(keys["sig"]["secret_seed"]).decode("ascii"),
        },
        "kem": {
            "public": base64.b64encode(keys["kem"]["public"]).decode("ascii"),
            "secret_seed": base64.b64encode(keys["kem"]["secret_seed"]).decode("ascii"),
        },
    }


def deserialize_keys_from_keyfile(keys: dict) -> dict:
    """Restore PQ byte keys after keyfile unlock."""
    if not is_pq_keys(keys):
        return keys
    sig_pub = keys["sig"]["public"]
    sig_seed = keys["sig"]["secret_seed"]
    kem_pub = keys["kem"]["public"]
    kem_seed = keys["kem"]["secret_seed"]
    if isinstance(sig_pub, str):
        sig_pub = base64.b64decode(sig_pub, validate=True)
    if isinstance(sig_seed, str):
        sig_seed = base64.b64decode(sig_seed, validate=True)
    if isinstance(kem_pub, str):
        kem_pub = base64.b64decode(kem_pub, validate=True)
    if isinstance(kem_seed, str):
        kem_seed = base64.b64decode(kem_seed, validate=True)
    return {
        "suite": SUITE_PQ,
        "key_id": keys["key_id"],
        "sig": {"public": sig_pub, "secret_seed": sig_seed},
        "kem": {"public": kem_pub, "secret_seed": kem_seed},
    }


def own_fingerprint(keys: dict) -> str:
    if is_pq_keys(keys):
        material = {
            "v": 1,
            "suite": SUITE_PQ,
            "key_id": keys["key_id"],
            "sig_public": base64.b64encode(keys["sig"]["public"]).decode("ascii"),
            "kem_public": base64.b64encode(keys["kem"]["public"]).decode("ascii"),
        }
        return pq_identity.public_fingerprint(material)
    return protocol.public_fingerprint(protocol.public_keys_from(keys))


def verify_peer_bundle(username: str, pubs: dict, identity_sig: str | None) -> bool:
    if is_pq_public_keys(pubs):
        full = dict(pubs)
        if "signature" not in full and identity_sig:
            full["signature"] = identity_sig
        full["username"] = protocol.normalize_username(username)
        return pq_identity.verify_identity_bundle(full)
    return protocol.verify_identity_bundle(username, pubs, identity_sig)


def peer_fingerprint(pubs: dict) -> str:
    if is_pq_public_keys(pubs):
        return pq_identity.public_fingerprint(pubs)
    return protocol.public_fingerprint(pubs)


def validate_relay_identity_response(
    username: str,
    response: dict,
    *,
    expect_suite: str | None = None,
) -> tuple[dict | None, str | None, str | None]:
    """Validate an untrusted /keys (or migrate) response.

    Returns (public_keys, locally_derived_fingerprint, error).
    Never trusts a relay-supplied fingerprint without deriving it from validated keys.
    """
    try:
        username = protocol.normalize_username(username)
    except ValueError as e:
        return None, None, str(e)
    if not isinstance(response, dict):
        return None, None, "invalid identity response"
    pubs = response.get("public_keys")
    if not isinstance(pubs, dict):
        pubs = response if "sig_public" in response or "rsa" in response else None
    if not isinstance(pubs, dict):
        return None, None, "missing public_keys"
    sig = response.get("identity_sig") or pubs.get("signature")
    if not verify_peer_bundle(username, pubs, sig):
        return None, None, "identity signature failed"
    # Bind username claim inside PQ bundles when present.
    claimed = pubs.get("username")
    if claimed is not None:
        try:
            if protocol.normalize_username(claimed) != username:
                return None, None, "bundle username mismatch"
        except ValueError:
            return None, None, "bundle username mismatch"
    if expect_suite == SUITE_PQ and not is_pq_public_keys(pubs):
        return None, None, "expected sealed-pq-v1 suite"
    if expect_suite == "rsa" and is_pq_public_keys(pubs):
        return None, None, "expected classical suite"
    local_fp = peer_fingerprint(pubs)
    claimed_fp = response.get("fingerprint")
    if claimed_fp is not None:
        if not isinstance(claimed_fp, str) or not protocol.fingerprint_equal(
            claimed_fp, local_fp
        ):
            return None, None, "relay fingerprint does not match validated keys"
    return pubs, local_fp, None


def relay_auth_payload(
    username: str,
    keys: dict,
    *,
    purpose: str,
    params: dict | None = None,
) -> dict[str, Any]:
    if is_pq_keys(keys):
        return pq_auth.auth_payload(
            username, keys["sig"]["secret_seed"], purpose=purpose, params=params
        )
    return protocol.inbox_auth_payload(
        username, keys["rsa"]["priv"], purpose=purpose, params=params
    )


def register_body(username: str, keys: dict) -> dict[str, Any]:
    if is_pq_keys(keys):
        bundle = pq_identity.sign_identity_bundle(username, keys)
        return {
            "username": username,
            "public_keys": bundle,
            "identity_sig": bundle["signature"],
        }
    pubs, sig = protocol.sign_identity_bundle(username, keys)
    return {"username": username, "public_keys": pubs, "identity_sig": sig}


def seal_message(
    plaintext: str | bytes,
    *,
    sender_keys: dict,
    recipient_pubs: dict,
    sender: str,
    recipient: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Seal for peer suite. Refuse mixed classical↔PQ (no silent downgrade).

    Classical-only sealing requires educational dual-flags (see ``classical_messaging_allowed``)
    (isolated educational relay). Ordinary clients must migrate to PQ.
    Opening historical classical ciphertext remains available via open_message.
    """
    self_pq = is_pq_keys(sender_keys)
    peer_pq = is_pq_public_keys(recipient_pubs)
    if self_pq != peer_pq:
        return None, (
            "Suite mismatch: both peers must use sealed-pq-v1 or both classical RSA. "
            "No silent downgrade."
        )
    if self_pq:
        raw = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
        env_keys = pq_identity.keys_for_envelope(sender_keys)
        kem_public = base64.b64decode(recipient_pubs["kem_public"], validate=True)
        env = pq_envelope.seal(
            raw,
            sender=sender,
            recipient=recipient,
            recipient_kem_public=kem_public,
            sender_sig_secret_seed=env_keys["sig_secret_seed"],
        )
        return env, None
    # Classical-only path — fail closed unless educational messaging is enabled.
    blocked = require_pq_operational_keys(sender_keys, context="Message send")
    if blocked:
        return None, blocked
    if not protocol.is_operational_scheme("rsa"):
        return None, "Scheme not allowed for networked messaging"
    payload = protocol.hybrid_encrypt(
        plaintext, sender_keys, recipient_pubs, "rsa", sender, recipient
    )
    return payload, None


def open_message(
    payload: dict,
    *,
    recipient_keys: dict,
    sender_pubs: dict,
    expected_recipient: str,
) -> tuple[str | None, bool, str]:
    """Return plaintext as str for parse_inner compatibility."""
    self_pq = is_pq_keys(recipient_keys)
    peer_pq = is_pq_public_keys(sender_pubs)
    payload_pq = isinstance(payload, dict) and payload.get("suite") == SUITE_PQ
    if self_pq != peer_pq or self_pq != payload_pq:
        return None, False, "suite mismatch"
    if self_pq:
        env_keys = pq_identity.keys_for_envelope(recipient_keys)
        sender_sig = base64.b64decode(sender_pubs["sig_public"], validate=True)
        pt, ok, reason = pq_envelope.open_envelope(
            payload,
            expected_recipient=expected_recipient,
            recipient_kem_secret_seed=env_keys["kem_secret_seed"],
            sender_sig_public=sender_sig,
        )
        if not ok:
            return None, False, reason
        return pt.decode("utf-8"), True, reason
    if not protocol.is_operational_scheme(payload.get("scheme")):
        return None, False, "scheme blocked"
    return protocol.hybrid_decrypt(
        payload,
        recipient_keys,
        sender_pubs["rsa"].encode(),
        expected_recipient=expected_recipient,
    )


def envelope_replay_id(payload: dict) -> str | None:
    if not isinstance(payload, dict):
        return None
    return payload.get("msg_nonce") or payload.get("nonce")
