# client_app.py — networked operational CLI (shares pq_client / pq_migrate with GUI).
import json
import os
import sys

import requests

import keyfile
import netconfig
import pq_client
import pq_identity
import pq_migrate
import pq_rotate
import protocol

SERVER_URL, _WS = netconfig.load_relay_urls()
# Explicit local-dev HTTP remains allowed when netconfig resolves loopback.

my_identity = None
my_keys = {}
my_state = {}
my_passphrase = None
KEY_FILE = "my_private_keys.json"
TRUST_FILE_CONTACTS = True


def _fingerprint_display(keys_or_pubs, *, own=False):
    if own:
        fp = pq_client.own_fingerprint(keys_or_pubs)
    else:
        fp = pq_client.peer_fingerprint(keys_or_pubs)
    return protocol.format_fingerprint_display(fp)


def _persist(state=None):
    global my_state
    if state is not None:
        my_state = state
    keyfile.save_keyfile(
        KEY_FILE,
        my_identity,
        pq_client.serialize_keys_for_keyfile(my_keys)
        if pq_client.is_pq_keys(my_keys)
        else my_keys,
        my_passphrase,
        my_state,
    )


def _ensure_registered():
    try:
        resp = requests.get(f"{SERVER_URL}/keys/{my_identity}", timeout=15)
        if resp.status_code == 404:
            body = pq_client.register_body(my_identity, my_keys)
            reg = requests.post(f"{SERVER_URL}/register", json=body, timeout=15)
            if reg.status_code == 200:
                print("Re-registered public keys on the server.")
            else:
                print(f"Could not re-register on the server: {reg.text}")
        elif resp.status_code != 200:
            print(f"Warning: server returned {resp.status_code} looking up your keys.")
    except requests.RequestException as e:
        print(f"Warning: server looks offline ({e}). Sending/inbox will fail until it is up.")


def _lookup_peer(username):
    """Fetch and pin peer identity; refuse silent substitution."""
    try:
        username = protocol.normalize_username(username)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    try:
        resp = requests.get(f"{SERVER_URL}/keys/{username}", timeout=15)
    except requests.RequestException as e:
        return {"ok": False, "error": str(e)}
    if resp.status_code != 200:
        return {"ok": False, "error": f"lookup failed ({resp.status_code})"}
    try:
        bundle = resp.json()
    except Exception:
        return {"ok": False, "error": "invalid identity response"}
    expect = pq_client.SUITE_PQ if pq_client.is_pq_keys(my_keys) else "rsa"
    pubs, fp, err = pq_client.validate_relay_identity_response(
        username, bundle, expect_suite=expect
    )
    if err:
        return {"ok": False, "error": err}
    contacts = my_state.setdefault("contacts", {})
    pinned = contacts.get(username)
    if pinned and pinned.get("fingerprint") and pinned["fingerprint"] != fp:
        return {
            "ok": False,
            "error": "contact fingerprint changed — confirm out of band",
            "code": "tofu",
            "fingerprint": fp,
        }
    if TRUST_FILE_CONTACTS and username not in contacts:
        contacts[username] = {"fingerprint": fp, "suite": pubs.get("suite")}
        _persist()
    elif pinned is None:
        return {
            "ok": False,
            "error": "new contact requires confirmation",
            "code": "tofu",
            "fingerprint": fp,
            "public_keys": pubs,
        }
    return {"ok": True, "public_keys": pubs, "fingerprint": fp}


def load_or_generate_keys():
    global my_keys, my_identity, my_state, my_passphrase

    if os.path.exists(KEY_FILE):
        print(f"Loading keys from {KEY_FILE}...")
        my_passphrase = keyfile.prompt_passphrase(confirm=False)
        try:
            my_identity, my_keys, encrypted, state, _session = keyfile.load_keyfile(
                KEY_FILE, my_passphrase
            )
        except Exception as e:
            print(f"Could not open keyfile: {e}")
            sys.exit(1)
        my_keys = pq_client.deserialize_keys_from_keyfile(my_keys)
        my_state = state or {}
        print(f"Welcome back, {my_identity}!")
        suite = "sealed-pq-v1" if pq_client.is_pq_keys(my_keys) else "classical-rsa"
        print(f"Identity suite: {suite}")
        if not encrypted:
            print("Keyfile was plaintext. Re-saving it encrypted with your passphrase.")
            _persist()
        print(f"Your public-key fingerprint: {_fingerprint_display(my_keys, own=True)}")
        pending = pq_migrate.pending_from_state(my_state)
        if pending and not pq_client.is_pq_keys(my_keys):
            print("Pending PQ migration detected — recovering.")
            migrate_to_pq_flow(confirm="MIGRATE", resume=True)
        elif pending and pq_client.is_pq_keys(my_keys):
            my_state.pop("pending_migration", None)
            _persist()
        rot_pending = pq_rotate.pending_from_state(my_state)
        if rot_pending and pq_client.is_pq_keys(my_keys):
            print("Pending PQ rotation detected — recovering.")
            rotate_pq_flow(resume=True)
        _ensure_registered()
        return

    print(f"No keys found at {KEY_FILE}. Setup required.")
    username = input("Choose a username: ").strip()
    if not username:
        print("Username cannot be empty.")
        sys.exit(1)
    my_passphrase = keyfile.prompt_passphrase(confirm=True)

    suite = pq_client.default_suite_id()
    if suite == "rsa":
        print(
            "SEALED_ALLOW_CLASSICAL_SIGNUP=1: generating classical RSA keys "
            "(educational / isolated — not the operational default)."
        )
        my_keys = protocol.generate_user_keys(rsa_only=True)
    else:
        print("Generating ML-DSA-65 + ML-KEM-768 identity (sealed-pq-v1)...")
        my_keys = pq_identity.generate_pq_identity()
    my_identity = protocol.normalize_username(username)
    my_state = {"contacts": {}, "seen": [], "rejected": []}
    print(f"Your public-key fingerprint: {_fingerprint_display(my_keys, own=True)}")

    body = pq_client.register_body(my_identity, my_keys)
    try:
        resp = requests.post(f"{SERVER_URL}/register", json=body, timeout=15)
        if resp.status_code == 200:
            print("Registered on server successfully.")
            _persist()
        else:
            print(f"Registration failed: {resp.text}")
            sys.exit(1)
    except requests.RequestException as e:
        print(f"Server offline or error: {e}")
        sys.exit(1)


def send_msg_flow():
    err = pq_client.require_pq_operational_keys(my_keys, context="CLI send")
    if err:
        print(err)
        print("Existing classical accounts: use Migrate to PQ, then send.")
        return
    recipient = input("Recipient username: ").strip()
    if not recipient:
        print("Recipient cannot be empty.")
        return
    looked = _lookup_peer(recipient)
    if not looked.get("ok"):
        print(f"Lookup failed: {looked.get('error')}")
        if looked.get("fingerprint"):
            print(f"Presented fingerprint: {looked['fingerprint']}")
            if input("Type CONFIRM to pin this contact: ").strip() == "CONFIRM":
                my_state.setdefault("contacts", {})[protocol.normalize_username(recipient)] = {
                    "fingerprint": looked["fingerprint"],
                    "suite": (looked.get("public_keys") or {}).get("suite"),
                }
                _persist()
                looked = _lookup_peer(recipient)
                if not looked.get("ok"):
                    print(f"Still blocked: {looked.get('error')}")
                    return
            else:
                return
        else:
            return
    message = input("Message: ")
    env, err = pq_client.seal_message(
        message,
        sender_keys=my_keys,
        recipient_pubs=looked["public_keys"],
        sender=my_identity,
        recipient=protocol.normalize_username(recipient),
    )
    if err:
        print(f"Seal failed: {err}")
        return
    try:
        send_resp = requests.post(
            f"{SERVER_URL}/send",
            json={
                "sender": my_identity,
                "recipient": protocol.normalize_username(recipient),
                "payload": env,
            },
            timeout=30,
        )
    except requests.RequestException as e:
        print(f"Send failed: {e}")
        return
    if send_resp.status_code == 200:
        print("Message sent.")
    else:
        print(f"Send failed: {send_resp.text}")


def migrate_to_pq_flow(confirm=None, resume=False):
    """Authenticated classical → sealed-pq-v1 upgrade keeping the username (COR-06)."""
    global my_keys
    if pq_client.is_pq_keys(my_keys) and not pq_migrate.pending_from_state(my_state):
        print("This account is already sealed-pq-v1.")
        return
    if not isinstance(my_keys, dict) or "rsa" not in my_keys:
        if pq_migrate.pending_from_state(my_state) and pq_client.is_pq_keys(
            pq_migrate.load_pending_keys(pq_migrate.pending_from_state(my_state))
        ):
            pass
        else:
            print("No classical RSA key available to authorize migration.")
            return
    if not resume:
        print(
            "This replaces your server identity with ML-DSA-65 + ML-KEM-768 while keeping "
            f"username @{my_identity}."
        )
        print(
            "Classical RSA proves continuity under current assumptions only — "
            "contacts must re-verify your new PQ fingerprint out of band."
        )
        confirm = confirm or input("Type MIGRATE to continue: ").strip()
        if confirm != "MIGRATE":
            print("Aborted.")
            return
        if my_passphrase is None:
            globals()["my_passphrase"] = keyfile.prompt_passphrase(confirm=True)

    def persist():
        _persist()

    try:
        new_keys, pq_fp, _pending = pq_migrate.ensure_pending(
            username=my_identity, classical_keys=my_keys, state=my_state, persist=persist
        )
    except (OSError, ValueError):
        print("Cannot validate or save pending migration; no relay update attempted.")
        return
    # Reuse classical keys for auth while pending.
    if not (isinstance(my_keys, dict) and "rsa" in my_keys):
        print("Cannot authorize migration without classical RSA key.")
        return
    status, data, detail = pq_migrate.run_migrate_http(
        server_url=SERVER_URL,
        username=my_identity,
        classical_keys=my_keys,
        pq_keys=new_keys,
        pq_fp=pq_fp,
    )
    if status not in ("ok", "already_pq"):
        print(f"Migration incomplete ({status}): {detail}")
        print("Pending PQ keys remain in the keyfile for retry.")
        return
    response_fp = (data or {}).get("fingerprint") if status == "ok" else None
    ok, reason = pq_migrate.verify_remote_matches_pending(
        server_url=SERVER_URL,
        username=my_identity,
        expected_fp=pq_fp,
        response_fp=response_fp,
    )
    if not ok:
        print(f"Refusing to finalize: {reason}")
        return
    backup = pq_migrate.finalize_keyfile(
        path=KEY_FILE,
        username=my_identity,
        pq_keys=new_keys,
        passphrase=my_passphrase,
        state=my_state,
    )
    my_keys = new_keys
    my_state.pop("pending_migration", None)
    print(f"Migrated. New fingerprint: {_fingerprint_display(my_keys, own=True)}")
    if backup:
        print(f"Classical keyfile backup: {backup}")
    if status == "ok" and data:
        print(data.get("note", ""))



def rotate_pq_flow(confirm=None, scope=None, resume=False):
    """Authenticated PQ→PQ identity rotation (COR-05)."""
    global my_keys
    if not pq_client.is_pq_keys(my_keys):
        pending = pq_rotate.pending_from_state(my_state)
        if pending:
            print("Pending rotation found but current keys are not PQ; unlock the PQ keyfile.")
        else:
            print("PQ identity required. Migrate classical accounts first.")
        return
    pending = pq_rotate.pending_from_state(my_state)
    if pending and not resume:
        print("Durable pending rotation found; resuming.")
        resume = True
    if not resume:
        print(
            "Rotate sealed-pq-v1 signing and/or encapsulation keys while keeping "
            f"username @{my_identity}."
        )
        print(
            "Contacts must re-verify your new fingerprint. SIG/both rotation leaves "
            "undelivered sender-signed envelopes unverifiable under the new directory key."
        )
        print("Unresolved outbox entries are blocked, not deleted.")
        scope = (scope or input("Scope [both|sig|kem] (default both): ").strip() or "both")
        try:
            scope = pq_rotate.normalize_scope(scope)
        except ValueError as e:
            print(e)
            return
        confirm = confirm or input("Type ROTATE to continue: ").strip()
        if confirm != "ROTATE":
            print("Aborted.")
            return
        if my_passphrase is None:
            globals()["my_passphrase"] = keyfile.prompt_passphrase(confirm=True)
    else:
        scope = (pending or {}).get("scope") or scope or "both"
        try:
            scope = pq_rotate.normalize_scope(scope)
        except ValueError as e:
            print(e)
            return

    def persist():
        _persist()

    _pubs, remote_fp, remote_ver, fetch_err = pq_rotate.fetch_remote_identity(
        SERVER_URL, my_identity
    )
    if pending:
        verr = pq_rotate.validate_pending_record(
            pending, username=my_identity, current_keys=my_keys, scope=scope
        )
        if verr:
            print(f"Pending rotation invalid: {verr}")
            return
        target = pending.get("target_fingerprint")
        if remote_fp and target and protocol.fingerprint_equal(remote_fp, target):
            print("Relay already shows pending target; finalizing.")
        else:
            remote_fp = None
    try:
        new_keys, pq_fp, pending = pq_rotate.ensure_pending(
            username=my_identity,
            current_keys=my_keys,
            state=my_state,
            persist=persist,
            scope=scope,
            expected_identity_version=remote_ver,
        )
    except pq_rotate.PersistFailed as e:
        print(f"Persist failed: {e}")
        return
    except ValueError as e:
        print(e)
        return
    expected_ver = pending.get("expected_identity_version")
    if expected_ver is None:
        if remote_ver is None:
            print(fetch_err or "Could not read identity_version")
            return
        pending["expected_identity_version"] = int(remote_ver)
        expected_ver = int(remote_ver)
        persist()
    if remote_fp and protocol.fingerprint_equal(remote_fp, pq_fp):
        status, data, detail = "ok", {"fingerprint": remote_fp}, "already on relay"
    else:
        status, data, detail = pq_rotate.run_rotate_http(
            server_url=SERVER_URL,
            username=my_identity,
            old_keys=my_keys,
            new_keys=new_keys,
            scope=pending.get("scope") or scope,
            expected_identity_version=int(expected_ver),
        )
    if status not in ("ok", "already"):
        ok, reason = pq_rotate.verify_remote_matches_pending(
            server_url=SERVER_URL, username=my_identity, expected_fp=pq_fp
        )
        if not ok:
            print(f"Rotation incomplete ({status}): {detail or reason}")
            print("Pending rotation keys remain in the keyfile for retry.")
            return
    response_fp = (data or {}).get("fingerprint") if status == "ok" else None
    ok, reason = pq_rotate.verify_remote_matches_pending(
        server_url=SERVER_URL,
        username=my_identity,
        expected_fp=pq_fp,
        response_fp=response_fp,
    )
    if not ok:
        print(f"Refusing to finalize: {reason}")
        return
    prior = my_keys
    pq_rotate.finalize_keyfile(
        path=KEY_FILE,
        username=my_identity,
        pq_keys=new_keys,
        passphrase=my_passphrase,
        state=my_state,
        prior_keys=prior,
        scope=pending.get("scope") or scope,
    )
    my_keys = new_keys
    my_state.pop("pending_rotation", None)
    # Reload historical open retention written by finalize.
    try:
        _u, _k, _, restored, _ = keyfile.load_keyfile(
            KEY_FILE, my_passphrase, require_encrypted=True
        )
        if isinstance(restored, dict):
            my_state.clear()
            my_state.update(restored)
    except Exception:
        pass
    print(f"Rotated. New fingerprint: {_fingerprint_display(my_keys, own=True)}")
    print("Contacts must re-verify. Unresolved outbox entries were blocked, not deleted.")
    if status == "ok" and data:
        print(data.get("note", ""))


def check_inbox():
    """Paginated inbox drain. CLI is transient display unless --durable is set later."""
    print(f"\n--- Inbox for {my_identity} ---")
    after_id = 0
    pages = 0
    displayed = 0
    while pages < 50:
        pages += 1
        params = {"after_id": int(after_id)}
        auth = pq_client.relay_auth_payload(
            my_identity, my_keys, purpose="inbox", params=params
        )
        try:
            resp = requests.post(f"{SERVER_URL}/inbox", json=auth, timeout=30)
        except requests.RequestException as e:
            print(f"Could not reach server: {e}")
            return
        if resp.status_code != 200:
            print(f"Error fetching messages: {resp.text}")
            return
        body = resp.json()
        messages = body.get("messages") or []
        if not messages and pages == 1:
            print("No messages.")
            return
        ack_ids = []
        page_snap = json.loads(json.dumps(my_state))
        for idx, item in enumerate(messages):
            sender = item["from"]
            data = item["payload"]
            mid = item.get("id")
            nonce = pq_client.envelope_replay_id(data)
            dkey = f"{sender}:{nonce}" if nonce else None
            if dkey and dkey in my_state.get("seen", []):
                if mid is not None:
                    ack_ids.append(mid)
                continue
            looked = _lookup_peer(sender)
            if looked.get("code") == "tofu":
                print(f"[{idx}] From {sender}: identity change — not acked")
                continue
            if not looked.get("ok"):
                print(f"[{idx}] From {sender}: {looked.get('error')} (not acked)")
                continue
            plaintext, ok, reason = pq_rotate.open_message_with_historical(
                data,
                recipient_keys=my_keys,
                sender_pubs=looked["public_keys"],
                expected_recipient=my_identity,
                state=my_state,
            )
            if not ok:
                print(f"[{idx}] From {sender}: failed ({reason}) — terminal reject")
                # Content-digest reject key (untrusted claimed nonce must not poison seen).
                import hashlib

                try:
                    ckey = hashlib.sha256(
                        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
                    ).hexdigest()
                except Exception:
                    ckey = dkey
                if ckey:
                    my_state.setdefault("rejected", []).append(ckey)
                if mid is not None:
                    ack_ids.append(mid)
                continue
            suite = data.get("suite") or data.get("scheme")
            print(f"[{idx}] From {sender}: {plaintext} (Verified, {suite})")
            displayed += 1
            if dkey:
                my_state.setdefault("seen", []).append(dkey)
                if len(my_state["seen"]) > 400:
                    my_state["seen"] = my_state["seen"][-400:]
            if mid is not None:
                ack_ids.append(mid)
        try:
            _persist()
        except Exception as e:
            my_state.clear()
            my_state.update(page_snap)
            print(f"Persist failed ({e}); inbox not acknowledged — will retry.")
            return
        if ack_ids:
            ack = pq_client.relay_auth_payload(
                my_identity,
                my_keys,
                purpose="inbox-ack",
                params={"message_ids": ack_ids},
            )
            try:
                response = requests.post(f"{SERVER_URL}/inbox/ack", json=ack, timeout=15)
                response.raise_for_status()
            except requests.RequestException:
                print("Warning: could not acknowledge inbox messages; they may reappear.")
        if not body.get("has_more"):
            break
        after_id = int(body.get("next_after_id") or after_id)
    print(f"Displayed {displayed} message(s) across {pages} page(s).")


def run(keyfile_path="my_private_keys.json"):
    global KEY_FILE
    KEY_FILE = keyfile_path
    print(f"=== Secure Client ({KEY_FILE}) ===")
    print(f"Relay: {SERVER_URL}")
    load_or_generate_keys()

    while True:
        print("\n1. Send Message  2. Check Inbox  3. Migrate to PQ  4. Rotate PQ  5. Exit")
        c = input("> ").strip()
        if c == "1":
            send_msg_flow()
        elif c == "2":
            check_inbox()
        elif c == "3":
            migrate_to_pq_flow()
        elif c == "4":
            rotate_pq_flow()
        elif c == "5":
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "my_private_keys.json")
