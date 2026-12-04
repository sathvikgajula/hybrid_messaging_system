"""Authenticated sealed-pq-v1 identity rotation (COR-05 / #38).

Distinct from classical→PQ migration (`pq_migrate.py`). The currently
registered ML-DSA-65 key authorizes replacement of signing and/or
encapsulation material. Clients persist pending private keys before the
relay call and finalize only when the remote fingerprint matches.
"""
from __future__ import annotations

import base64
import copy
import os
import time
from typing import Any, Callable

import requests
from Crypto.Random import get_random_bytes

import keyfile
import pq_client
import pq_identity
import protocol
from crypto_backend import SEALED_PQ_V1, kem, signatures
from crypto_backend.exceptions import AuthenticationFailed, InvalidKeyMaterial

ROTATE_PREFIX = "sealed-rotate-pq-v1"
ROTATE_CONTEXT = b"identity-rotate"
SCOPES = frozenset({"both", "sig", "kem"})

PHASE_LOCAL = "local_persisted"
PHASE_SERVER = "server_accepted"
PHASE_DONE = "finalized"


def pending_from_state(state: dict | None) -> dict | None:
    if not isinstance(state, dict):
        return None
    pending = state.get("pending_rotation")
    if not isinstance(pending, dict) or not pending.get("pq_keys"):
        return None
    return pending


def load_pending_keys(pending: dict) -> dict:
    return pq_client.deserialize_keys_from_keyfile(pending["pq_keys"])


def normalize_scope(scope: str | None) -> str:
    raw = (scope or "both").strip().lower()
    if raw not in SCOPES:
        raise ValueError("rotation scope must be both, sig, or kem")
    return raw


def mint_rotated_identity(current: dict[str, Any], scope: str) -> dict[str, Any]:
    """Mint new local secrets according to scope; always assigns a new key_id."""
    if not pq_client.is_pq_keys(current):
        raise ValueError("PQ identity required for rotation")
    scope = normalize_scope(scope)
    key_id = get_random_bytes(8).hex()
    if scope == "both":
        return pq_identity.generate_pq_identity()
    if scope == "sig":
        sig = signatures.generate_sig_keypair()
        return {
            "suite": pq_identity.SUITE_ID,
            "key_id": key_id,
            "sig": {"public": sig.public_key, "secret_seed": sig.secret_seed},
            "kem": {
                "public": current["kem"]["public"],
                "secret_seed": current["kem"]["secret_seed"],
            },
        }
    # kem-only: keep signing key, rotate encapsulation material.
    enc = kem.generate_kem_keypair()
    return {
        "suite": pq_identity.SUITE_ID,
        "key_id": key_id,
        "sig": {
            "public": current["sig"]["public"],
            "secret_seed": current["sig"]["secret_seed"],
        },
        "kem": {"public": enc.public_key, "secret_seed": enc.secret_seed},
    }


def rotate_transcript(
    username: str,
    timestamp: int,
    nonce: str,
    *,
    old_key_id: str,
    expected_identity_version: int,
    scope: str,
    new_fingerprint: str,
) -> bytes:
    username = protocol.normalize_username(username)
    scope = normalize_scope(scope)
    return (
        f"{ROTATE_PREFIX}|{username}|{int(timestamp)}|{nonce}|"
        f"{old_key_id}|{int(expected_identity_version)}|{scope}|{new_fingerprint}"
    ).encode("utf-8")


def authorize_rotation(
    username: str,
    old_keys: dict[str, Any],
    *,
    new_fingerprint: str,
    scope: str,
    expected_identity_version: int,
) -> dict[str, Any]:
    """Sign rotation transcript with the currently registered ML-DSA secret."""
    if not pq_client.is_pq_keys(old_keys):
        raise ValueError("PQ signing key required to authorize rotation")
    username = protocol.normalize_username(username)
    scope = normalize_scope(scope)
    if not isinstance(new_fingerprint, str) or len(new_fingerprint) != 64:
        raise ValueError("new_fingerprint must be 64 hex chars")
    timestamp = int(time.time())
    nonce = get_random_bytes(16).hex()
    old_key_id = old_keys["key_id"]
    transcript = rotate_transcript(
        username,
        timestamp,
        nonce,
        old_key_id=old_key_id,
        expected_identity_version=expected_identity_version,
        scope=scope,
        new_fingerprint=new_fingerprint,
    )
    signature = signatures.sign(
        old_keys["sig"]["secret_seed"],
        transcript,
        context=ROTATE_CONTEXT,
        suite_id=pq_identity.SUITE_ID,
    )
    return {
        "username": username,
        "timestamp": timestamp,
        "nonce": nonce,
        "old_key_id": old_key_id,
        "expected_identity_version": int(expected_identity_version),
        "scope": scope,
        "new_fingerprint": new_fingerprint,
        "rotation_signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_rotation_authorization(
    username: str,
    timestamp: int,
    nonce: str,
    *,
    old_key_id: str,
    expected_identity_version: int,
    scope: str,
    new_fingerprint: str,
    rotation_signature_b64: str,
    old_sig_public: bytes,
) -> bool:
    try:
        username = protocol.normalize_username(username)
        scope = normalize_scope(scope)
        if abs(int(time.time()) - int(timestamp)) > protocol.AUTH_WINDOW_SECONDS:
            return False
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128):
            return False
        if not isinstance(old_key_id, str) or len(old_key_id) != 16:
            return False
        int(old_key_id, 16)
        if not isinstance(new_fingerprint, str) or len(new_fingerprint) != 64:
            return False
        int(new_fingerprint, 16)
        if int(expected_identity_version) < 1:
            return False
        signature = base64.b64decode(rotation_signature_b64, validate=True)
        if len(signature) != SEALED_PQ_V1.sig_signature_bytes:
            return False
        if len(old_sig_public) != SEALED_PQ_V1.sig_public_bytes:
            return False
        transcript = rotate_transcript(
            username,
            timestamp,
            nonce,
            old_key_id=old_key_id,
            expected_identity_version=int(expected_identity_version),
            scope=scope,
            new_fingerprint=new_fingerprint,
        )
        signatures.verify(
            old_sig_public,
            signature,
            transcript,
            context=ROTATE_CONTEXT,
            suite_id=pq_identity.SUITE_ID,
        )
        return True
    except (
        ValueError,
        TypeError,
        AuthenticationFailed,
        InvalidKeyMaterial,
    ):
        return False


def ensure_pending(
    *,
    username: str,
    current_keys: dict,
    state: dict,
    persist: Callable[[], None],
    scope: str = "both",
    expected_identity_version: int | None = None,
) -> tuple[dict, str, dict]:
    """Return (new_keys, fingerprint, pending_record), creating once if needed."""
    scope = normalize_scope(scope)
    pending = pending_from_state(state)
    if pending:
        keys = load_pending_keys(pending)
        fp = pending.get("target_fingerprint") or pq_client.own_fingerprint(keys)
        if pending.get("target_fingerprint") != fp:
            pending["target_fingerprint"] = fp
            persist()
        return keys, fp, pending
    keys = mint_rotated_identity(current_keys, scope)
    fp = pq_client.own_fingerprint(keys)
    pending = {
        "op_id": os.urandom(16).hex(),
        "username": username,
        "target_fingerprint": fp,
        "pq_keys": pq_client.serialize_keys_for_keyfile(keys),
        "phase": PHASE_LOCAL,
        "scope": scope,
        "old_key_id": current_keys["key_id"],
        "old_fingerprint": pq_client.own_fingerprint(current_keys),
        "expected_identity_version": (
            int(expected_identity_version)
            if expected_identity_version is not None
            else None
        ),
    }
    state["pending_rotation"] = pending
    persist()
    return keys, fp, pending


def fetch_remote_identity(
    server_url: str, username: str, timeout: float = 15
) -> tuple[dict | None, str | None, int | None, str | None]:
    """Fetch /keys → (pubs, local_fp, identity_version, error)."""
    try:
        resp = requests.get(f"{server_url.rstrip('/')}/keys/{username}", timeout=timeout)
    except requests.RequestException as e:
        return None, None, None, str(e)
    if resp.status_code != 200:
        return None, None, None, f"lookup failed ({resp.status_code})"
    try:
        data = resp.json()
    except Exception:
        return None, None, None, "invalid identity response"
    pubs, fp, err = pq_client.validate_relay_identity_response(
        username, data, expect_suite=pq_client.SUITE_PQ
    )
    if err:
        return None, None, None, err
    ver = data.get("identity_version")
    try:
        ver_i = int(ver) if ver is not None else None
    except (TypeError, ValueError):
        ver_i = None
    return pubs, fp, ver_i, None


def build_rotate_request(
    username: str,
    old_keys: dict,
    new_keys: dict,
    *,
    scope: str,
    expected_identity_version: int,
) -> dict:
    body = pq_client.register_body(username, new_keys)
    new_fp = pq_identity.public_fingerprint(body["public_keys"])
    auth = authorize_rotation(
        username,
        old_keys,
        new_fingerprint=new_fp,
        scope=scope,
        expected_identity_version=expected_identity_version,
    )
    return {
        "username": username,
        "timestamp": auth["timestamp"],
        "nonce": auth["nonce"],
        "old_key_id": auth["old_key_id"],
        "expected_identity_version": auth["expected_identity_version"],
        "scope": auth["scope"],
        "rotation_signature": auth["rotation_signature"],
        "public_keys": body["public_keys"],
        "identity_sig": body["identity_sig"],
    }


def verify_remote_matches_pending(
    *,
    server_url: str,
    username: str,
    expected_fp: str,
    response_fp: str | None = None,
    response_body: dict | None = None,
) -> tuple[bool, str]:
    pubs, local_fp, _ver, err = fetch_remote_identity(server_url, username)
    if err or not local_fp:
        return False, err or "could not verify registered identity after rotation"
    if response_body is not None:
        _p, body_fp, body_err = pq_client.validate_relay_identity_response(
            username, response_body, expect_suite=pq_client.SUITE_PQ
        )
        if body_err or body_fp != expected_fp:
            return False, body_err or "rotate response keys do not match pending identity"
    elif response_fp is not None:
        if not isinstance(response_fp, str) or not protocol.fingerprint_equal(
            response_fp, local_fp
        ):
            return False, "rotate response fingerprint does not match validated keys"
    if local_fp != expected_fp:
        return False, "registered identity does not match pending PQ keys"
    return True, "ok"


def run_rotate_http(
    *,
    server_url: str,
    username: str,
    old_keys: dict,
    new_keys: dict,
    scope: str,
    expected_identity_version: int,
    timeout: float = 30,
) -> tuple[str, dict | None, str]:
    """POST rotate. status: ok | already | conflict | stale | error | offline."""
    payload = build_rotate_request(
        username,
        old_keys,
        new_keys,
        scope=scope,
        expected_identity_version=expected_identity_version,
    )
    try:
        resp = requests.post(
            f"{server_url.rstrip('/')}/identity/rotate-pq",
            json=payload,
            timeout=timeout,
        )
    except requests.RequestException as e:
        return "offline", None, str(e)
    if resp.status_code == 200:
        try:
            data = resp.json()
        except Exception:
            data = {}
        return "ok", data, "ok"
    if resp.status_code == 409:
        detail = _http_detail(resp)
        low = detail.lower()
        if "stale" in low or "version" in low:
            return "stale", None, detail
        return "conflict", None, detail
    if resp.status_code == 400 and "already" in (resp.text or "").lower():
        return "already", None, _http_detail(resp)
    return "error", None, _http_detail(resp)


def _http_detail(resp) -> str:
    try:
        detail = resp.json().get("detail")
        if detail:
            return str(detail)
    except Exception:
        pass
    return (resp.text or f"HTTP {resp.status_code}")[:300]


def finalize_keyfile(
    *,
    path: str,
    username: str,
    pq_keys: dict,
    passphrase: str,
    state: dict | None,
    session=None,
) -> None:
    """Write finalized PQ keys; clear pending_rotation."""
    new_state = copy.deepcopy(state) if isinstance(state, dict) else {}
    new_state.pop("pending_rotation", None)
    # Never silently discard durable outgoing operations. Mark unresolved
    # submissions blocked under the new identity; accepted entries may still
    # finalize locally without a new network submission.
    box = new_state.get("pending_outbox")
    if isinstance(box, dict):
        for _key, entry in box.items():
            if not isinstance(entry, dict):
                continue
            if entry.get("status") == "accepted":
                entry["identity_rotated"] = True
                continue
            entry["identity_rotated"] = True
            entry["status"] = "blocked_identity"
            entry["blocked_reason"] = (
                "Identity rotated; prior sealed envelope cannot be safely "
                "retransmitted under the new signing key"
            )
    groups = new_state.get("pending_group_ops")
    if isinstance(groups, dict):
        for _gid, op in groups.items():
            if isinstance(op, dict) and op.get("status") not in ("done", "cancelled"):
                op["identity_rotated"] = True
                if op.get("status") != "accepted":
                    op["status"] = "blocked_identity"
    keyfile.save_keyfile(
        path,
        username,
        pq_client.serialize_keys_for_keyfile(pq_keys),
        passphrase,
        new_state,
        session=session,
    )
