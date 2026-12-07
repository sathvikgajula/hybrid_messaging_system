"""Shared classical→PQ identity migration state machine (COR-06).

Persist pending PQ private keys before irreversible remote replacement.
Finalize only when the registered remote identity matches the pending keys.
"""
from __future__ import annotations

import copy
import os
import shutil
from typing import Any, Callable

import requests

import keyfile
import pq_client
import pq_identity
import protocol

PHASE_LOCAL = "local_persisted"
PHASE_SERVER = "server_accepted"
PHASE_DONE = "finalized"


def pending_from_state(state: dict | None) -> dict | None:
    if not isinstance(state, dict):
        return None
    pending = state.get("pending_migration")
    if not isinstance(pending, dict) or not pending.get("pq_keys"):
        return None
    return pending


def load_pending_keys(pending: dict) -> dict:
    return pq_client.deserialize_keys_from_keyfile(pending["pq_keys"])


def ensure_pending(
    *,
    username: str,
    classical_keys: dict,
    state: dict,
    persist: Callable[[], None],
) -> tuple[dict, str, dict]:
    """Return (pq_keys, fingerprint, pending_record), creating once if needed."""
    pending = pending_from_state(state)
    if pending:
        keys = load_pending_keys(pending)
        fp = pq_client.own_fingerprint(keys)
        if pending.get("username", username) != username or pending.get("target_fingerprint") not in (None, fp):
            raise ValueError("Pending migration does not match local account or keys")
        if pending.get("target_fingerprint") is None:
            pending["target_fingerprint"] = fp
            try:
                persist()
            except Exception:
                pending.pop("target_fingerprint", None)
                raise
        return keys, fp, pending
    keys = pq_identity.generate_pq_identity()
    fp = pq_client.own_fingerprint(keys)
    pending = {
        "op_id": os.urandom(16).hex(),
        "username": username,
        "target_fingerprint": fp,
        "pq_keys": pq_client.serialize_keys_for_keyfile(keys),
        "phase": PHASE_LOCAL,
        "source_suite": "classical-rsa",
    }
    state["pending_migration"] = pending
    try:
        persist()
    except Exception:
        state.pop("pending_migration", None)
        raise
    return keys, fp, pending


def fetch_remote_identity(
    server_url: str, username: str, timeout: float = 15
) -> tuple[dict | None, str | None, str | None]:
    """Fetch /keys and return (pubs, local_fp, error) — never trust relay fp alone."""
    try:
        resp = requests.get(f"{server_url.rstrip('/')}/keys/{username}", timeout=timeout)
    except requests.RequestException as e:
        return None, None, str(e)
    if resp.status_code != 200:
        return None, None, f"lookup failed ({resp.status_code})"
    try:
        data = resp.json()
    except Exception:
        return None, None, "invalid identity response"
    return pq_client.validate_relay_identity_response(
        username, data, expect_suite=pq_client.SUITE_PQ
    )


def fetch_remote_fingerprint(server_url: str, username: str, timeout: float = 15) -> str | None:
    _pubs, fp, err = fetch_remote_identity(server_url, username, timeout=timeout)
    return fp if err is None else None


def build_migrate_request(username: str, classical_keys: dict, pq_keys: dict, pq_fp: str) -> dict:
    auth = protocol.migrate_pq_authorization(username, classical_keys["rsa"]["priv"], pq_fp)
    body = pq_client.register_body(username, pq_keys)
    return {
        "username": username,
        "timestamp": auth["timestamp"],
        "nonce": auth["nonce"],
        "classical_signature": auth["classical_signature"],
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
    """Confirm registered keys match pending fingerprint via local derivation.

    A relay-supplied fingerprint is never sufficient by itself.
    """
    pubs, local_fp, err = fetch_remote_identity(server_url, username)
    if err or not local_fp:
        return False, err or "could not verify registered identity after migration"
    if response_body is not None:
        _p, body_fp, body_err = pq_client.validate_relay_identity_response(
            username, response_body, expect_suite=pq_client.SUITE_PQ
        )
        if body_err or body_fp != expected_fp:
            return False, body_err or "migrate response keys do not match pending identity"
    elif response_fp is not None:
        # Claimed response fp must match both local derivation and pending keys.
        if not isinstance(response_fp, str) or not protocol.fingerprint_equal(
            response_fp, local_fp
        ):
            return False, "migrate response fingerprint does not match validated keys"
    if local_fp != expected_fp:
        return False, "registered identity does not match pending PQ keys"
    return True, "ok"


def run_migrate_http(
    *,
    server_url: str,
    username: str,
    classical_keys: dict,
    pq_keys: dict,
    pq_fp: str,
    timeout: float = 30,
) -> tuple[str, dict | None, str]:
    """POST migrate. Returns (status, json_or_none, detail).

    status: ok | already_pq | conflict | error | offline
    """
    payload = build_migrate_request(username, classical_keys, pq_keys, pq_fp)
    try:
        resp = requests.post(
            f"{server_url.rstrip('/')}/identity/migrate-pq",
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
        return "conflict", None, _http_detail(resp)
    if resp.status_code == 400 and "already pq" in (resp.text or "").lower():
        return "already_pq", None, _http_detail(resp)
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
) -> str | None:
    """Write finalized PQ keys; clear pending_migration. Returns backup path if created."""
    backup = path + ".classical.bak"
    created = None
    if os.path.exists(path) and not os.path.exists(backup):
        try:
            shutil.copy2(path, backup)
            created = backup
        except OSError:
            created = None
    new_state = copy.deepcopy(state) if isinstance(state, dict) else {}
    new_state.pop("pending_migration", None)
    keyfile.save_keyfile(
        path,
        username,
        pq_client.serialize_keys_for_keyfile(pq_keys),
        passphrase,
        new_state,
        session=session,
    )
    return created
