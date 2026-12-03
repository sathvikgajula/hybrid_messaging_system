# client_app.py — networked operational CLI (shares pq_client with GUI).
import os
import sys

import requests

import keyfile
import pq_client
import pq_identity
import protocol

SERVER_URL = "http://127.0.0.1:8000"

my_identity = None
my_keys = {}
KEY_FILE = "my_private_keys.json"


def _fingerprint_display(keys_or_pubs, *, own=False):
    if own:
        fp = pq_client.own_fingerprint(keys_or_pubs)
    else:
        fp = pq_client.peer_fingerprint(keys_or_pubs)
    return protocol.format_fingerprint_display(fp)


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


def load_or_generate_keys():
    global my_keys, my_identity

    if os.path.exists(KEY_FILE):
        print(f"Loading keys from {KEY_FILE}...")
        passphrase = keyfile.prompt_passphrase(confirm=False)
        try:
            my_identity, my_keys, encrypted, _state, _session = keyfile.load_keyfile(
                KEY_FILE, passphrase
            )
        except Exception as e:
            print(f"Could not open keyfile: {e}")
            sys.exit(1)
        my_keys = pq_client.deserialize_keys_from_keyfile(my_keys)
        print(f"Welcome back, {my_identity}!")
        suite = "sealed-pq-v1" if pq_client.is_pq_keys(my_keys) else "classical-rsa"
        print(f"Identity suite: {suite}")
        if not encrypted:
            print("Keyfile was plaintext. Re-saving it encrypted with your passphrase.")
            keyfile.save_keyfile(
                KEY_FILE,
                my_identity,
                pq_client.serialize_keys_for_keyfile(my_keys),
                passphrase,
            )
        print(f"Your public-key fingerprint: {_fingerprint_display(my_keys, own=True)}")
        _ensure_registered()
        return

    print(f"No keys found at {KEY_FILE}. Setup required.")
    username = input("Choose a username: ").strip()
    if not username:
        print("Username cannot be empty.")
        sys.exit(1)
    passphrase = keyfile.prompt_passphrase(confirm=True)

    suite = pq_client.default_suite_id()
    if suite == "rsa":
        print(
            "SEALED_DEFAULT_SUITE=rsa: generating classical RSA operational keys "
            "(educational ElGamal/Rabin are not generated for networked accounts)."
        )
        my_keys = protocol.generate_user_keys(rsa_only=True)
    else:
        print("Generating ML-DSA-65 + ML-KEM-768 identity (sealed-pq-v1)...")
        my_keys = pq_identity.generate_pq_identity()
    my_identity = protocol.normalize_username(username)
    print(f"Your public-key fingerprint: {_fingerprint_display(my_keys, own=True)}")

    body = pq_client.register_body(my_identity, my_keys)
    try:
        resp = requests.post(f"{SERVER_URL}/register", json=body, timeout=15)
        if resp.status_code == 200:
            print("Registered on server successfully.")
            keyfile.save_keyfile(
                KEY_FILE,
                my_identity,
                pq_client.serialize_keys_for_keyfile(my_keys),
                passphrase,
            )
        else:
            print(f"Registration failed: {resp.text}")
            sys.exit(1)
    except requests.RequestException as e:
        print(f"Server offline or error: {e}")
        sys.exit(1)


def send_msg_flow():
    recipient = input("Recipient username: ").strip()
    if not recipient:
        print("Recipient cannot be empty.")
        return

    try:
        resp = requests.get(f"{SERVER_URL}/keys/{recipient}", timeout=15)
    except requests.RequestException as e:
        print(f"Could not reach server: {e}")
        return

    if resp.status_code != 200:
        print("User not found on server.")
        return

    bundle = resp.json()
    pubs = bundle.get("public_keys", bundle)
    sig = bundle.get("identity_sig")
    if not pq_client.verify_peer_bundle(recipient, pubs, sig):
        print("Identity signature failed. Refusing to send.")
        return
    print(f"Recipient fingerprint: {_fingerprint_display(pubs)}")

    if pq_client.is_pq_keys(my_keys) != pq_client.is_pq_public_keys(pubs):
        print(
            "Suite mismatch with that account (PQ vs classical). "
            "No silent downgrade — both peers must match."
        )
        return

    if pq_client.is_pq_keys(my_keys):
        print("Sending with sealed-pq-v1 (ML-KEM-768 + ML-DSA-65).")
    else:
        print("Sending with classical RSA hybrid (legacy account).")

    msg_text = input("Message: ")
    if not msg_text:
        print("Message cannot be empty.")
        return

    payload, err = pq_client.seal_message(
        msg_text,
        sender_keys=my_keys,
        recipient_pubs=pubs,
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
                "payload": payload,
            },
            timeout=30,
        )
    except requests.RequestException as e:
        print(f"Could not reach server: {e}")
        return

    if send_resp.status_code == 200:
        print("Encrypted message sent.")
    else:
        print(f"Send failed: {send_resp.text}")


def migrate_to_pq_flow():
    """Authenticated classical → sealed-pq-v1 upgrade keeping the username (COR-06)."""
    global my_keys
    if pq_client.is_pq_keys(my_keys):
        print("This account is already sealed-pq-v1.")
        return
    if not isinstance(my_keys, dict) or "rsa" not in my_keys:
        print("No classical RSA key available to authorize migration.")
        return
    print(
        "This replaces your server identity with ML-DSA-65 + ML-KEM-768 while keeping "
        f"username @{my_identity}."
    )
    print(
        "Classical RSA proves continuity under current assumptions only — "
        "contacts must re-verify your new PQ fingerprint out of band."
    )
    confirm = input("Type MIGRATE to continue: ").strip()
    if confirm != "MIGRATE":
        print("Aborted.")
        return
    passphrase = keyfile.prompt_passphrase(confirm=True)
    # Persist pending PQ keys before irreversible remote replacement (COR-06).
    new_keys = pq_identity.generate_pq_identity()
    pq_fp = pq_client.own_fingerprint(new_keys)
    pending_state = {
        "pending_migration": {
            "target_fingerprint": pq_fp,
            "pq_keys": pq_client.serialize_keys_for_keyfile(new_keys),
            "phase": "local_persisted",
        }
    }
    keyfile.save_keyfile(
        KEY_FILE,
        my_identity,
        pq_client.serialize_keys_for_keyfile(my_keys)
        if pq_client.is_pq_keys(my_keys)
        else my_keys,
        passphrase,
        pending_state,
    )
    auth = protocol.migrate_pq_authorization(
        my_identity, my_keys["rsa"]["priv"], pq_fp
    )
    body = pq_client.register_body(my_identity, new_keys)
    payload = {
        "username": my_identity,
        "timestamp": auth["timestamp"],
        "nonce": auth["nonce"],
        "classical_signature": auth["classical_signature"],
        "public_keys": body["public_keys"],
        "identity_sig": body["identity_sig"],
    }
    try:
        resp = requests.post(
            f"{SERVER_URL}/identity/migrate-pq", json=payload, timeout=30
        )
    except requests.RequestException as e:
        print(f"Could not reach server: {e}")
        print("Pending PQ keys were saved in the keyfile; re-run migrate after reconnect.")
        return
    if resp.status_code == 400 and "already pq" in (resp.text or "").lower():
        print("Server already holds PQ identity; finalizing local keys from pending state.")
    elif resp.status_code != 200:
        print(f"Migration failed: {resp.text}")
        print("Pending PQ keys remain in the keyfile for retry.")
        return
    elif resp.status_code == 200:
        server_fp = resp.json().get("fingerprint")
        if server_fp and server_fp != pq_fp:
            print("Server fingerprint mismatch; refusing to finalize.")
            return
    my_keys = new_keys
    backup = KEY_FILE + ".classical.bak"
    if os.path.exists(KEY_FILE) and not os.path.exists(backup):
        try:
            import shutil

            shutil.copy2(KEY_FILE, backup)
        except OSError as e:
            print(f"Warning: could not write classical keyfile backup ({e})")
    keyfile.save_keyfile(
        KEY_FILE,
        my_identity,
        pq_client.serialize_keys_for_keyfile(my_keys),
        passphrase,
        {},
    )
    print(f"Migrated. New fingerprint: {_fingerprint_display(my_keys, own=True)}")
    print(f"Classical keyfile backup (if created): {backup}")
    if resp.status_code == 200:
        print(resp.json().get("note", ""))


def check_inbox():
    print(f"\n--- Inbox for {my_identity} ---")
    auth = pq_client.relay_auth_payload(my_identity, my_keys, purpose="inbox")
    try:
        resp = requests.post(f"{SERVER_URL}/inbox", json=auth, timeout=30)
    except requests.RequestException as e:
        print(f"Could not reach server: {e}")
        return

    if resp.status_code != 200:
        print(f"Error fetching messages: {resp.text}")
        return

    messages = resp.json().get("messages", [])
    if not messages:
        print("No messages.")
        return

    ack_ids = []
    for idx, item in enumerate(messages):
        sender = item["from"]
        data = item["payload"]
        mid = item.get("id")
        try:
            key_resp = requests.get(f"{SERVER_URL}/keys/{sender}", timeout=15)
            if key_resp.status_code != 200:
                print(f"[{idx}] From {sender}: sender key not found (not acked)")
                continue
            bundle = key_resp.json()
            pubs = bundle.get("public_keys", bundle)
            sig = bundle.get("identity_sig")
            if not pq_client.verify_peer_bundle(sender, pubs, sig):
                print(f"[{idx}] From {sender}: identity signature failed (not acked)")
                continue
            plaintext, ok, reason = pq_client.open_message(
                data,
                recipient_keys=my_keys,
                sender_pubs=pubs,
                expected_recipient=my_identity,
            )
            if not ok:
                print(f"[{idx}] From {sender}: failed ({reason}) — terminal reject acked")
                if mid is not None:
                    ack_ids.append(mid)
                continue
            suite = data.get("suite") or data.get("scheme")
            print(f"[{idx}] From {sender}: {plaintext} (Verified, {suite})")
            if mid is not None:
                ack_ids.append(mid)
        except Exception as e:
            print(f"[{idx}] From {sender}: Error ({e}) (not acked)")

    if ack_ids:
        ack = pq_client.relay_auth_payload(my_identity, my_keys, purpose="inbox-ack")
        ack["message_ids"] = ack_ids
        try:
            requests.post(f"{SERVER_URL}/inbox/ack", json=ack, timeout=15)
        except requests.RequestException:
            print("Warning: could not acknowledge inbox messages; they may reappear.")


def run(keyfile_path="my_private_keys.json"):
    global KEY_FILE
    KEY_FILE = keyfile_path
    print(f"=== Secure Client ({KEY_FILE}) ===")
    load_or_generate_keys()

    while True:
        print("\n1. Send Message  2. Check Inbox  3. Migrate to PQ  4. Exit")
        c = input("> ").strip()
        if c == "1":
            send_msg_flow()
        elif c == "2":
            check_inbox()
        elif c == "3":
            migrate_to_pq_flow()
        elif c == "4":
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "my_private_keys.json")
