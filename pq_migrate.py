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
        fp = pending.get("target_fingerprint") or pq_client.own_fingerprint(keys)
        if pending.get("target_fingerprint") != fp:
            pending["target_fingerprint"] = fp
            persist()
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
    persist()
    return keys, fp, pending


def fetch_remote_fingerprint(server_url: str, username: str, timeout: float = 15) -> str | None:
    try:
        resp = requests.get(f"{server_url.rstrip('/')}/keys/{username}", timeout=timeout)
    except requests.RequestException:
        return None
    if resp.status_code != 200:
        return None
    data = resp.json()
    fp = data.get("fingerprint")
    if isinstance(fp, str) and len(fp) == 64:
        return fp
    pubs = data.get("public_keys") or data
    if pq_client.is_pq_public_keys(pubs):
        return pq_client.peer_fingerprint(pubs)
    return None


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
) -> tuple[bool, str]:
    """Independently confirm registered identity matches pending fingerprint."""
    if response_fp is not None:
        if not isinstance(response_fp, str) or len(response_fp) != 64:
            return False, "migrate response missing fingerprint"
        if response_fp != expected_fp:
            return False, "server fingerprint does not match pending identity"
    remote = fetch_remote_fingerprint(server_url, username)
    if remote is None:
        return False, "could not verify registered identity after migration"
    if remote != expected_fp:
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
