#!/usr/bin/env python3
"""COR-04 / COR-10 recovery hooks (Workstream C scaffold).

Exercises existing relay HTTP + keyfile APIs for durable ack and outbox/group
replay without rewriting ``client_gui.py`` / ``server.py`` (those remain owned
by COR-11 / foundations / COR-05 worktrees).

Hooks:
1. Durable inbox survives client-side restart simulation (keyfile reload); ack
   still authenticates and deletes.
2. Pending outbox entries round-trip through encrypted keyfile and replay via
   ``/send``.
3. Group packed payloads stored in outbox fan out to N recipients after reload.

Exit 0 on success; prints JSON summary.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import keyfile
import pq_auth
import pq_client
import pq_envelope
import pq_identity
import protocol


def _wait(url, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError("relay not ready")


def _post(url, body):
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status, json.loads(resp.read().decode())


def _register(base, name, ident):
    bundle = pq_identity.sign_identity_bundle(name, ident)
    st, out = _post(
        f"{base}/register",
        {
            "username": name,
            "public_keys": bundle,
            "identity_sig": bundle["signature"],
        },
    )
    if st != 200:
        raise RuntimeError(out)
    return bundle


def main() -> int:
    port = int(os.environ.get("SEALED_COR04_HOOK_PORT", "8792"))
    base = f"http://127.0.0.1:{port}"
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    xftp = tempfile.mkdtemp()
    env = os.environ.copy()
    env["SEALED_DB"] = db.name
    env["SEALED_XFTP_DIR"] = xftp
    env["SEALED_BIND"] = "127.0.0.1"
    env["SEALED_PORT"] = str(port)
    env.pop("SEALED_TESTING", None)

    err_log = tempfile.NamedTemporaryFile(
        prefix="sealed-hook-err-", suffix=".log", delete=False
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", "import server; server.run_relay()"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=err_log,
    )
    summary = {"hooks": {}, "ok": True}
    try:
        _wait(base + "/")
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        carol = pq_identity.generate_pq_identity()
        _register(base, "hookalice", alice)
        _register(base, "hookbob", bob)
        _register(base, "hookcarol", carol)
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        ck = pq_identity.keys_for_envelope(carol)

        # --- Hook 1: durable ack after client restart simulation ---
        env_msg = pq_envelope.seal(
            b"survive-restart",
            sender="hookalice",
            recipient="hookbob",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        st, _ = _post(
            f"{base}/send",
            {"sender": "hookalice", "recipient": "hookbob", "payload": env_msg},
        )
        assert st == 200
        # Simulate client restart: persist + reload keyfile (encrypted state).
        kf = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
        kf.close()
        state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": {},
            "pending_membership": {},
        }
        keys = pq_client.serialize_keys_for_keyfile(bob)
        keyfile.save_keyfile(kf.name, "hookbob", keys, "hook-pass", state)
        user, _keys, _enc, _state, _sess = keyfile.load_keyfile(kf.name, "hook-pass")
        assert user == "hookbob"
        auth = pq_auth.auth_payload(
            "hookbob", bob["sig"]["secret_seed"], purpose="inbox", params={"after_id": 0}
        )
        st, page = _post(f"{base}/inbox", auth)
        assert st == 200
        msgs = page.get("messages") or []
        assert msgs, "inbox empty after durable send"
        mid = msgs[0]["id"]
        pt, ok, reason = pq_envelope.open_envelope(
            msgs[0]["payload"],
            expected_recipient="hookbob",
            recipient_kem_secret_seed=bk["kem_secret_seed"],
            sender_sig_public=ak["sig_public"],
        )
        assert ok and pt == b"survive-restart", reason
        ack = pq_auth.auth_payload(
            "hookbob",
            bob["sig"]["secret_seed"],
            purpose="inbox-ack",
            params={"message_ids": [mid]},
        )
        st, acked = _post(f"{base}/inbox/ack", ack)
        assert st == 200 and acked.get("deleted") == 1
        summary["hooks"]["cor04_durable_ack_after_keyfile_reload"] = {
            "ok": True,
            "message_id": mid,
        }

        # --- Hook 2: outbox persist + replay ---
        pending = pq_envelope.seal(
            b"outbox-replay",
            sender="hookalice",
            recipient="hookbob",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        state_a = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": {
                "dm:hook:1": {"to": "hookbob", "payload": pending, "ts": time.time()}
            },
            "pending_membership": {},
        }
        kf_a = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
        kf_a.close()
        keyfile.save_keyfile(
            kf_a.name,
            "hookalice",
            pq_client.serialize_keys_for_keyfile(alice),
            "hook-pass",
            state_a,
        )
        _u, _k, _enc, reloaded_state, _sess = keyfile.load_keyfile(
            kf_a.name, "hook-pass"
        )
        entry = (reloaded_state.get("pending_outbox") or {}).get("dm:hook:1")
        assert entry is not None, "outbox missing after reload"
        st, _ = _post(
            f"{base}/send",
            {
                "sender": "hookalice",
                "recipient": entry["to"],
                "payload": entry["payload"],
            },
        )
        assert st == 200
        auth = pq_auth.auth_payload(
            "hookbob", bob["sig"]["secret_seed"], purpose="inbox", params={"after_id": 0}
        )
        st, page = _post(f"{base}/inbox", auth)
        assert st == 200
        found = False
        ids = []
        for m in page.get("messages") or []:
            pt, ok, _ = pq_envelope.open_envelope(
                m["payload"],
                expected_recipient="hookbob",
                recipient_kem_secret_seed=bk["kem_secret_seed"],
                sender_sig_public=ak["sig_public"],
            )
            if ok and pt == b"outbox-replay":
                found = True
                ids.append(m["id"])
        assert found
        if ids:
            ack = pq_auth.auth_payload(
                "hookbob",
                bob["sig"]["secret_seed"],
                purpose="inbox-ack",
                params={"message_ids": ids},
            )
            _post(f"{base}/inbox/ack", ack)
        summary["hooks"]["cor04_outbox_keyfile_replay"] = {"ok": True}

        # --- Hook 3: group fan-out recovery from outbox ---
        gid = protocol.new_group_id()
        packed = protocol.pack_group(
            gid,
            "hook-group",
            ["hookalice", "hookbob", "hookcarol"],
            "recover-me",
            event="message",
            membership_epoch=1,
        )
        packed_b = packed.encode() if isinstance(packed, str) else packed
        group_box = {}
        for name, kem in (("hookbob", bk["kem_public"]), ("hookcarol", ck["kem_public"])):
            sealed = pq_envelope.seal(
                packed_b,
                sender="hookalice",
                recipient=name,
                recipient_kem_public=kem,
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
            group_box[f"gmsg:{gid}:{name}"] = {
                "to": name,
                "payload": sealed,
                "ts": time.time(),
            }
        state_g = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": group_box,
            "pending_membership": {},
        }
        kf_g = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
        kf_g.close()
        keyfile.save_keyfile(
            kf_g.name,
            "hookalice",
            pq_client.serialize_keys_for_keyfile(alice),
            "hook-pass",
            state_g,
        )
        _u, _k, _enc, reloaded_g, _sess = keyfile.load_keyfile(kf_g.name, "hook-pass")
        box = reloaded_g.get("pending_outbox") or {}
        assert box and len(box) == 2
        for _k, entry in box.items():
            st, _ = _post(
                f"{base}/send",
                {
                    "sender": "hookalice",
                    "recipient": entry["to"],
                    "payload": entry["payload"],
                },
            )
            assert st == 200, entry["to"]
        summary["hooks"]["cor10_group_outbox_fanout_replay"] = {
            "ok": True,
            "recipients": 2,
            "group_id": gid,
        }
    except Exception as e:
        summary["ok"] = False
        summary["error"] = repr(e)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        try:
            err_log.flush()
            err_log.close()
            with open(err_log.name, "r", errors="replace") as ef:
                summary["relay_stderr_tail"] = ef.read()[-2000:]
            os.unlink(err_log.name)
        except OSError:
            pass

    print(json.dumps(summary, indent=2))
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
