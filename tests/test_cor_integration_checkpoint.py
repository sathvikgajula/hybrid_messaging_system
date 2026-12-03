"""Behavioral regression tests for the bounded pre-merge integration checkpoint."""
import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import client_app
import client_gui
import database
import pq_auth
import pq_client
import pq_envelope
import pq_identity
import pq_migrate
import protocol
import server


def _pq_pair(name_a, name_b):
    a = pq_identity.generate_pq_identity()
    b = pq_identity.generate_pq_identity()
    return a, b


def _register(client, name, ident=None):
    ident = ident or pq_identity.generate_pq_identity()
    bundle = pq_identity.sign_identity_bundle(name, ident)
    resp = client.post(
        "/register",
        json={
            "username": name,
            "public_keys": bundle,
            "identity_sig": bundle["signature"],
        },
    )
    assert resp.status_code == 200, resp.text
    return ident, bundle


class TestLocalFingerprintTrust(unittest.TestCase):
    def test_validate_trusted_bundle(self):
        ident = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("alicefp", ident)
        local = pq_identity.public_fingerprint(pubs)
        body = {
            "username": "alicefp",
            "public_keys": pubs,
            "identity_sig": pubs["signature"],
            "fingerprint": local,
            "suite": pq_identity.SUITE_ID,
        }
        out, fp, err = pq_client.validate_relay_identity_response(
            "alicefp", body, expect_suite=pq_client.SUITE_PQ
        )
        self.assertIsNone(err)
        self.assertEqual(fp, local)
        self.assertEqual(out["sig_public"], pubs["sig_public"])

    def test_substituted_bundle_with_trusted_fingerprint_rejected(self):
        trusted = pq_identity.generate_pq_identity()
        attacker = pq_identity.generate_pq_identity()
        trusted_pubs = pq_identity.sign_identity_bundle("bobfp", trusted)
        attack_pubs = pq_identity.sign_identity_bundle("bobfp", attacker)
        trusted_fp = pq_identity.public_fingerprint(trusted_pubs)
        body = {
            "username": "bobfp",
            "public_keys": attack_pubs,
            "identity_sig": attack_pubs["signature"],
            # Relay lies: advertises previously trusted fingerprint.
            "fingerprint": trusted_fp,
        }
        pubs, fp, err = pq_client.validate_relay_identity_response("bobfp", body)
        self.assertIsNone(pubs)
        self.assertIsNone(fp)
        self.assertIn("fingerprint", err)

    def test_invalid_signature_rejected(self):
        ident = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("carolfp", ident)
        pubs = dict(pubs)
        pubs["signature"] = ("00" * 32) + pubs["signature"][64:]
        body = {"public_keys": pubs, "identity_sig": pubs["signature"]}
        _p, _f, err = pq_client.validate_relay_identity_response("carolfp", body)
        self.assertIsNotNone(err)

    def test_incorrect_username_rejected(self):
        ident = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("davefp", ident)
        body = {"public_keys": pubs, "identity_sig": pubs["signature"]}
        _p, _f, err = pq_client.validate_relay_identity_response("notdave", body)
        self.assertIsNotNone(err)

    def test_incorrect_suite_rejected(self):
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("eveclassic", classical)
        body = {"public_keys": pubs, "identity_sig": sig}
        _p, _f, err = pq_client.validate_relay_identity_response(
            "eveclassic", body, expect_suite=pq_client.SUITE_PQ
        )
        self.assertIn("suite", err)

    def test_cli_lookup_uses_local_fingerprint(self):
        ident = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("clipq", ident)
        local_fp = pq_identity.public_fingerprint(pubs)
        lied = {
            "username": "clipq",
            "public_keys": pubs,
            "identity_sig": pubs["signature"],
            "fingerprint": "ff" * 32,
        }

        class Resp:
            status_code = 200

            def json(self):
                return lied

        state = {"contacts": {"clipq": {"fingerprint": local_fp}}}
        keys = ident
        with mock.patch.object(client_app.requests, "get", return_value=Resp()):
            with mock.patch.object(client_app, "my_state", state):
                with mock.patch.object(client_app, "my_keys", keys):
                    with mock.patch.object(client_app, "TRUST_FILE_CONTACTS", False):
                        out = client_app._lookup_peer("clipq")
        self.assertFalse(out.get("ok"))
        self.assertIn("fingerprint", out.get("error", ""))

    def test_migrate_matching_claimed_fp_different_keys(self):
        expected_ident = pq_identity.generate_pq_identity()
        other = pq_identity.generate_pq_identity()
        expected_pubs = pq_identity.sign_identity_bundle("migfp", expected_ident)
        other_pubs = pq_identity.sign_identity_bundle("migfp", other)
        expected_fp = pq_identity.public_fingerprint(expected_pubs)
        # Remote returns different keys but claims the expected fingerprint.
        remote = {
            "username": "migfp",
            "public_keys": other_pubs,
            "identity_sig": other_pubs["signature"],
            "fingerprint": expected_fp,
        }
        with mock.patch.object(
            pq_migrate,
            "fetch_remote_identity",
            return_value=(None, None, "relay fingerprint does not match validated keys"),
        ):
            ok, reason = pq_migrate.verify_remote_matches_pending(
                server_url="http://127.0.0.1:9",
                username="migfp",
                expected_fp=expected_fp,
                response_body=remote,
            )
        self.assertFalse(ok)

        # Also exercise validate path directly as migration would.
        _p, _f, err = pq_client.validate_relay_identity_response(
            "migfp", remote, expect_suite=pq_client.SUITE_PQ
        )
        self.assertIsNotNone(err)


class TestIngestSameIdentifier(unittest.TestCase):
    def _messenger(self, bob_keys, alice_pubs, alice_fp):
        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m.lock = threading.RLock()
        m.username = "bobingest"
        m.keys = bob_keys
        m.state = {"seen": [], "rejected": [], "chats": {}, "tofu": {}}
        m.state["tofu"]["aliceingest"] = {
            "fingerprint": alice_fp,
            "public_keys": alice_pubs,
            "confirmed": True,
        }
        m.passphrase = "x"
        m._key_session = None
        m.events = __import__("queue").Queue()
        m._persist = lambda: None
        m._emit = lambda e: None
        m.lookup = lambda username, trust_if_new=True: {
            "ok": True,
            "username": "aliceingest",
            "public_keys": alice_pubs,
            "fingerprint": alice_fp,
        }
        return m

    def test_same_msg_nonce_corrupt_then_valid(self):
        bob = pq_identity.generate_pq_identity()
        alice = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("aliceingest", alice)
        fp = pq_identity.public_fingerprint(pubs)
        m = self._messenger(bob, pubs, fp)
        env = pq_envelope.seal(
            protocol.pack_direct("hello").encode("utf-8"),
            sender="aliceingest",
            recipient="bobingest",
            recipient_kem_public=pq_identity.keys_for_envelope(bob)["kem_public"],
            sender_sig_secret_seed=pq_identity.keys_for_envelope(alice)["sig_secret_seed"],
        )
        bad = dict(env)
        # Corrupt ciphertext while keeping the same authenticated msg_nonce claim.
        ct = bad["ciphertext"]
        bad["ciphertext"] = ct[:-4] + ("0000" if not ct.endswith("0000") else "1111")
        self.assertEqual(env["msg_nonce"], bad["msg_nonce"])
        self.assertEqual(m._ingest("aliceingest", bad, persist=False), "reject")
        self.assertFalse(m.state["seen"])
        self.assertTrue(m.state["rejected"])
        status = m._ingest("aliceingest", env, persist=False)
        self.assertEqual(status, "ok")
        self.assertTrue(m.state["seen"])

    def test_persist_failure_does_not_commit_seen(self):
        bob = pq_identity.generate_pq_identity()
        alice = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("aliceingest", alice)
        fp = pq_identity.public_fingerprint(pubs)
        m = self._messenger(bob, pubs, fp)

        def boom():
            raise OSError("disk full")

        m._persist = boom
        env = pq_envelope.seal(
            protocol.pack_direct("persist-me").encode("utf-8"),
            sender="aliceingest",
            recipient="bobingest",
            recipient_kem_public=pq_identity.keys_for_envelope(bob)["kem_public"],
            sender_sig_secret_seed=pq_identity.keys_for_envelope(alice)["sig_secret_seed"],
        )
        self.assertEqual(m._ingest("aliceingest", env, persist=True), "retry")
        self.assertFalse(m.state["seen"])
        # Redelivery after durable persist works.
        m._persist = lambda: None
        self.assertEqual(m._ingest("aliceingest", env, persist=True), "ok")
        self.assertTrue(m.state["seen"])

    def test_drain_single_flight(self):
        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m.lock = threading.RLock()
        m.username = "drainuser"
        m.keys = pq_identity.generate_pq_identity()
        m.state = {"seen": [], "rejected": [], "chats": {}, "tofu": {}}
        m.passphrase = "x"
        m._key_session = None
        m.events = __import__("queue").Queue()
        m._persist = lambda: None
        m._emit = lambda e: None
        m._inbox_drain_lock = threading.Lock()
        m._session_gen = 1
        m.ws = None
        m.online = False
        started = threading.Event()
        release = threading.Event()

        def slow_auth(*a, **k):
            started.set()
            release.wait(2)
            return {
                "username": "drainuser",
                "timestamp": 1,
                "nonce": "ab" * 16,
                "signature": "cd" * 32,
                "after_id": 0,
            }

        class BoomResp:
            status_code = 500
            text = "stop"

            def json(self):
                return {}

        m._relay_auth = slow_auth
        with mock.patch.object(client_gui, "requests") as req:
            req.post.return_value = BoomResp()
            req.RequestException = Exception
            t = threading.Thread(target=m.drain_inbox, daemon=True)
            t.start()
            self.assertTrue(started.wait(2))
            skipped = m.drain_inbox()
            self.assertTrue(skipped.get("skipped"))
            release.set()
            t.join(2)


class TestRateTimestampCap(unittest.TestCase):
    def setUp(self):
        server.reset_rate_limits()
        self._t = 1000.0
        server._rate_time = lambda: self._t

    def tearDown(self):
        server.reset_rate_limits()
        server._rate_time = time.monotonic

    def test_existing_bucket_cannot_exceed_global_cap(self):
        prev = server.MAX_RATE_TIMESTAMPS
        server.MAX_RATE_TIMESTAMPS = 5
        try:
            self.assertTrue(server._rate_ok("a", 100, 60))
            self.assertTrue(server._rate_ok("a", 100, 60))
            self.assertTrue(server._rate_ok("b", 100, 60))
            self.assertTrue(server._rate_ok("b", 100, 60))
            self.assertTrue(server._rate_ok("c", 100, 60))
            # Cap reached via existing buckets — further inserts fail closed.
            self.assertFalse(server._rate_ok("a", 100, 60))
            self.assertFalse(server._rate_ok("new", 100, 60))
            self.assertEqual(server._rate_timestamp_count_locked(), 5)
        finally:
            server.MAX_RATE_TIMESTAMPS = prev


class TestAcceptIdempotencyAtCapacity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        database.configure(self.tmp.name)

    def test_identical_retry_at_replay_cap(self):
        prev = database.MAX_REPLAY_ROWS
        database.MAX_REPLAY_ROWS = 2
        try:
            env = {"suite": "sealed-pq-v1", "msg_nonce": "aa" * 16, "ciphertext": "x"}
            mid = database.accept_message(
                "alice", "bob", env, env["msg_nonce"], ttl_seconds=3600
            )
            # Fill remaining capacity with another nonce.
            database.accept_message(
                "alice",
                "bob",
                {"suite": "sealed-pq-v1", "msg_nonce": "bb" * 16, "ciphertext": "y"},
                "bb" * 16,
                ttl_seconds=3600,
            )
            with self.assertRaises(ValueError):
                database.accept_message(
                    "alice",
                    "bob",
                    {"suite": "sealed-pq-v1", "msg_nonce": "cc" * 16, "ciphertext": "z"},
                    "cc" * 16,
                    ttl_seconds=3600,
                )
            # Identical retry of first still resolves.
            with self.assertRaises(database.ReplayDuplicate) as ctx:
                database.accept_message(
                    "alice", "bob", env, env["msg_nonce"], ttl_seconds=3600
                )
            self.assertEqual(ctx.exception.message_id, mid)
        finally:
            database.MAX_REPLAY_ROWS = prev

    def test_consume_deletes_only_returned_page(self):
        for i in range(5):
            database.store_message("a", "pageuser", {"i": i, "pad": "x" * 20})
        page = database.fetch_messages("pageuser", consume=True, limit=2, max_bytes=10_000_000)
        self.assertEqual(len(page), 2)
        remaining = database.fetch_messages_page("pageuser", limit=10)
        self.assertEqual(len(remaining["messages"]), 3)

    def test_created_at_zero_not_expired(self):
        with __import__("sqlite3").connect(database.DB_NAME) as conn:
            conn.execute(
                """INSERT INTO messages
                   (sender, recipient, encrypted_data, created_at, payload_sha256, payload_bytes)
                   VALUES ('a','legacy','{}',0,'',2)"""
            )
            conn.commit()
        deleted = database.expire_messages(1)
        self.assertEqual(deleted, 0)
        stamped = database.stamp_unknown_created_at(now=1)
        self.assertEqual(stamped, 1)
        deleted = database.expire_messages(10_000)
        self.assertEqual(deleted, 1)


class TestWsIdentityInvalidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)

    def test_operation_rejected_after_identity_migrate(self):
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("wsmiguser", classical)
        self.assertEqual(
            self.client.post(
                "/register",
                json={
                    "username": "wsmiguser",
                    "public_keys": pubs,
                    "identity_sig": sig,
                },
            ).status_code,
            200,
        )
        bob, _ = _register(self.client, "wsmigbob")
        auth = protocol.inbox_auth_payload(
            "wsmiguser", classical["rsa"]["priv"], purpose="ws"
        )
        with self.client.websocket_connect("/ws") as ws:
            ws.send_json({"type": "auth", **auth})
            ok = ws.receive_json()
            self.assertEqual(ok["type"], "ok")
            ver = ok["identity_version"]
            # Migrate identity while connection is live.
            pq = pq_identity.generate_pq_identity()
            body = pq_client.register_body("wsmiguser", pq)
            fp = pq_identity.public_fingerprint(body["public_keys"])
            mig = protocol.migrate_pq_authorization(
                "wsmiguser", classical["rsa"]["priv"], fp
            )
            resp = self.client.post(
                "/identity/migrate-pq",
                json={
                    "username": "wsmiguser",
                    "timestamp": mig["timestamp"],
                    "nonce": mig["nonce"],
                    "classical_signature": mig["classical_signature"],
                    "public_keys": body["public_keys"],
                    "identity_sig": body["identity_sig"],
                },
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertGreater(
                database.get_identity_version("wsmiguser"), ver
            )
            ak = pq_identity.keys_for_envelope(pq)
            bk = pq_identity.keys_for_envelope(bob)
            sealed = pq_envelope.seal(
                b"post-migrate",
                sender="wsmiguser",
                recipient="wsmigbob",
                recipient_kem_public=bk["kem_public"],
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
            accepted = False
            try:
                ws.send_json(
                    {"type": "send", "to": "wsmigbob", "payload": sealed}
                )
                msg = ws.receive_json()
                accepted = msg.get("type") == "sent"
            except Exception:
                accepted = False
            self.assertFalse(accepted)
        auth_bob = pq_auth.auth_payload(
            "wsmigbob", bob["sig"]["secret_seed"], purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth_bob)
        self.assertEqual(inbox.status_code, 200)
        from_stale = [
            item
            for item in inbox.json().get("messages") or []
            if item.get("from") == "wsmiguser"
        ]
        self.assertEqual(from_stale, [])


class TestGroupReinviteEpoch(unittest.TestCase):
    def test_stale_reinvite_rejected(self):
        m = client_gui.Messenger()
        m.username = "carol"
        gid = protocol.new_group_id()
        cid = f"grp:{gid}"
        m.state = {
            "tofu": {},
            "chats": {
                cid: {
                    "type": "group",
                    "group_id": gid,
                    "title": "G",
                    "members": ["alice", "bob"],
                    "membership_epoch": 3,
                    "creator": "alice",
                    "left": True,
                    "messages": [],
                    "updated": 0,
                }
            },
            "seen": [],
        }
        stale = {
            "kind": "group",
            "event": "invite",
            "group_id": gid,
            "title": "G",
            "members": ["alice", "bob", "carol"],
            "membership_epoch": 3,
            "text": "",
        }
        self.assertEqual(m._ingest_group("alice", stale, "rsa"), "reject")
        self.assertTrue(m.state["chats"][cid]["left"])
        fresh = dict(stale)
        fresh["membership_epoch"] = 4
        self.assertEqual(m._ingest_group("alice", fresh, "rsa"), "ok")
        self.assertFalse(m.state["chats"][cid].get("left"))


class TestXftpAbortOnExhaustion(unittest.TestCase):
    def test_push_aborts_after_put_failure(self):
        from Crypto.Hash import SHA256

        m = client_gui.Messenger.__new__(client_gui.Messenger)
        chunk = protocol.XFTP_CHUNK_SIZES[0]
        m._xftp_tx = {
            "file_id": "aa" * 16,
            "put_secret": "bb" * 32,
            "key": os.urandom(32),
            "index": 0,
            "chunk_size": chunk,
            "size": chunk,
            "n_chunks": 1,
            "received": 0,
            "buf": bytearray(),
            "hasher": SHA256.new(),
            "pending_cipher": {},
        }
        m._xftp_url = lambda fid, idx: f"http://example/{fid}/{idx}"
        m._xftp_abort = mock.Mock(wraps=lambda: setattr(m, "_xftp_tx", None) or None)

        class FailResp:
            status_code = 500
            text = "boom"
            headers = {}

        with mock.patch.object(client_gui, "requests") as req:
            req.put.return_value = FailResp()
            req.RequestException = Exception
            req.delete.return_value = FailResp()
            out = m.xftp_push(
                "aa" * 16, base64.b64encode(b"\x00" * chunk).decode()
            )
        self.assertFalse(out.get("ok"))
        self.assertEqual(out.get("code"), "aborted")
        self.assertIsNone(m._xftp_tx)


class TestMultiClientGroupFanout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)

    def test_create_add_remove_partial_and_reinvite(self):
        alice, alice_pubs = _register(self.client, "grpalice")
        bob, bob_pubs = _register(self.client, "grpbob")
        carol, carol_pubs = _register(self.client, "grpcarol")

        def make_messenger(name, keys, pubs_map):
            m = client_gui.Messenger.__new__(client_gui.Messenger)
            m.lock = threading.RLock()
            m.username = name
            m.keys = keys
            m.state = {
                "seen": [],
                "rejected": [],
                "chats": {},
                "tofu": {},
                "pending_membership": {},
            }
            for peer, pubs in pubs_map.items():
                m.state["tofu"][peer] = {
                    "fingerprint": pq_identity.public_fingerprint(pubs),
                    "public_keys": pubs,
                    "confirmed": True,
                }
            m.passphrase = "x"
            m._key_session = None
            m.events = __import__("queue").Queue()
            m._persist = lambda: None
            m._emit = lambda e: None
            m.active_chat = None
            m.ws = None
            m.online = False
            m._inbox_drain_lock = threading.Lock()
            m._session_gen = 1

            def lookup(username, trust_if_new=True):
                u = protocol.normalize_username(username)
                pin = m.state["tofu"][u]
                return {
                    "ok": True,
                    "username": u,
                    "public_keys": pin["public_keys"],
                    "fingerprint": pin["fingerprint"],
                }

            m.lookup = lookup

            def send_envelope(to_user, plaintext, scheme=None, *, op_key=None, sealed=None):
                looked = m.lookup(to_user)
                payload = sealed
                if payload is None:
                    payload, err = pq_client.seal_message(
                        plaintext,
                        sender_keys=m.keys,
                        recipient_pubs=looked["public_keys"],
                        sender=m.username,
                        recipient=looked["username"],
                    )
                    if err:
                        return {"ok": False, "error": err}
                resp = self.client.post(
                    "/send",
                    json={
                        "sender": m.username,
                        "recipient": looked["username"],
                        "payload": payload,
                    },
                )
                if resp.status_code != 200:
                    return {"ok": False, "error": resp.text, "code": "rejected", "payload": payload}
                return {"ok": True, "id": resp.json().get("id"), "payload": payload}

            m._send_envelope = send_envelope
            return m

        pubs = {
            "grpalice": alice_pubs,
            "grpbob": bob_pubs,
            "grpcarol": carol_pubs,
        }
        ma = make_messenger("grpalice", alice, pubs)
        mb = make_messenger("grpbob", bob, pubs)
        mc = make_messenger("grpcarol", carol, pubs)

        created = ma.create_group("Checkpoint", "grpbob grpcarol")
        self.assertTrue(created.get("ok"), created)
        gid = created["id"].split(":", 1)[1]

        def drain(m, ident):
            auth = pq_auth.auth_payload(
                m.username, ident["sig"]["secret_seed"], purpose="inbox"
            )
            body = self.client.post("/inbox", json=auth).json()
            for item in body.get("messages") or []:
                m._ingest(item["from"], item["payload"], persist=False)

        drain(mb, bob)
        drain(mc, carol)
        self.assertIn(f"grp:{gid}", mb.state["chats"])
        self.assertIn(f"grp:{gid}", mc.state["chats"])

        ma.active_chat = created["id"]
        # Partial failure on remove: first notify ok, second fails.
        real_send = ma._send_envelope
        calls = {"n": 0}

        def flaky(to_user, plaintext, scheme=None, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                return {"ok": False, "error": "forced", "code": "rejected"}
            return real_send(to_user, plaintext, scheme, **kwargs)

        ma._send_envelope = flaky
        removed = ma.remove_from_group("grpcarol")
        self.assertFalse(removed.get("ok"))
        self.assertEqual(removed.get("code"), "partial")
        self.assertTrue(ma.state.get("pending_membership"))
        # Retry after "restart" (pending retained).
        ma._send_envelope = real_send
        retry = ma.retry_pending_membership()
        self.assertTrue(retry.get("ok"), retry)
        self.assertFalse(ma.state.get("pending_membership"))

        drain(mb, bob)
        drain(mc, carol)
        self.assertTrue(mc.state["chats"][f"grp:{gid}"].get("left"))

        # Reinvite at newer epoch.
        ma._send_envelope = real_send
        again = ma.invite_to_group("grpcarol")
        self.assertTrue(again.get("ok"), again)
        drain(mc, carol)
        self.assertFalse(mc.state["chats"][f"grp:{gid}"].get("left"))

        # Group text after membership change.
        ma.active_chat = created["id"]
        sent = ma.send("after-reinvite")
        self.assertTrue(sent.get("ok"), sent)
        drain(mb, bob)
        drain(mc, carol)
        self.assertTrue(
            any(
                x.get("text") == "after-reinvite"
                for x in mb.state["chats"][f"grp:{gid}"]["messages"]
            )
        )


if __name__ == "__main__":
    unittest.main()
