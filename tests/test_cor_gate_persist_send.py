"""Final integration-gate tests: persist rollback, stable send, group restart."""
import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import client_gui
import database
import keyfile
import pq_auth
import pq_client
import pq_envelope
import pq_identity
import protocol
import server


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


class TestPersistRollback(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old_data = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.bob = pq_identity.generate_pq_identity()
        self.alice = pq_identity.generate_pq_identity()
        self.alice_pubs = pq_identity.sign_identity_bundle("alicegate", self.alice)
        self.alice_fp = pq_identity.public_fingerprint(self.alice_pubs)
        self.m = client_gui.Messenger.__new__(client_gui.Messenger)
        self.m.lock = threading.RLock()
        self.m.username = "bobgate"
        self.m.keys = self.bob
        self.m.passphrase = "gate-pass"
        self.m._key_session = None
        self.m.state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {
                "alicegate": {
                    "fingerprint": self.alice_fp,
                    "public_keys": self.alice_pubs,
                    "confirmed": True,
                }
            },
            "pending_outbox": {},
            "pending_membership": {},
        }
        self.m.events = __import__("queue").Queue()
        self.m.call = None
        self.m._emit = lambda e: None
        self.m.lookup = lambda username, trust_if_new=True: {
            "ok": True,
            "username": "alicegate",
            "public_keys": self.alice_pubs,
            "fingerprint": self.alice_fp,
        }
        # Seed keyfile so reload works.
        keyfile.save_keyfile(
            client_gui._key_path("bobgate"),
            "bobgate",
            pq_client.serialize_keys_for_keyfile(self.bob),
            "gate-pass",
            self.m.state,
        )

    def tearDown(self):
        client_gui.DATA_DIR = self._old_data

    def _seal_direct(self, text):
        return pq_envelope.seal(
            protocol.pack_direct(text).encode("utf-8"),
            sender="alicegate",
            recipient="bobgate",
            recipient_kem_public=pq_identity.keys_for_envelope(self.bob)["kem_public"],
            sender_sig_secret_seed=pq_identity.keys_for_envelope(self.alice)[
                "sig_secret_seed"
            ],
        )

    def test_dm_persist_fail_then_redelivery_one_message(self):
        env = self._seal_direct("hello-once")
        fails = {"n": 0}
        real_persist = self.m._persist

        def flaky():
            fails["n"] += 1
            if fails["n"] == 1:
                raise OSError("disk full")
            return real_persist()

        self.m._persist = flaky
        self.assertEqual(self.m._ingest("alicegate", env, persist=True), "retry")
        # Conversation must not keep a rolled-back append.
        chats = self.m.state.get("chats") or {}
        texts = []
        for c in chats.values():
            texts.extend(m.get("text") for m in c.get("messages") or [])
        self.assertNotIn("hello-once", texts)
        self.assertFalse(self.m.state.get("seen"))

        # Redelivery after durable persist succeeds once.
        self.assertEqual(self.m._ingest("alicegate", env, persist=True), "ok")
        texts = []
        for c in (self.m.state.get("chats") or {}).values():
            texts.extend(m.get("text") for m in c.get("messages") or [])
        self.assertEqual(texts.count("hello-once"), 1)
        # Duplicate delivery is recognized.
        self.assertEqual(self.m._ingest("alicegate", env, persist=True), "duplicate")
        texts = []
        for c in (self.m.state.get("chats") or {}).values():
            texts.extend(m.get("text") for m in c.get("messages") or [])
        self.assertEqual(texts.count("hello-once"), 1)

        # Reload from encrypted keyfile.
        _u, keys, _, state, sess = keyfile.load_keyfile(
            client_gui._key_path("bobgate"), "gate-pass", require_encrypted=True
        )
        self.assertIn("alicegate", (state.get("seen") or [])[0])
        self.assertEqual(
            sum(
                1
                for c in (state.get("chats") or {}).values()
                for m in c.get("messages") or []
                if m.get("text") == "hello-once"
            ),
            1,
        )

    def test_batch_persist_fail_no_ack(self):
        env = self._seal_direct("batch-msg")
        self.m._inbox_drain_lock = threading.Lock()
        self.m._session_gen = 1
        self.m.ws = None
        self.m.online = False
        acked = []
        self.m._ack_queued = lambda ids: acked.extend(ids)
        self.m._relay_auth = lambda purpose, params=None: {
            "username": "bobgate",
            "timestamp": 1,
            "nonce": "ab" * 16,
            "signature": "cd" * 32,
            **(params or {}),
        }

        class Page:
            status_code = 200

            def json(self):
                return {
                    "messages": [{"id": 42, "from": "alicegate", "payload": env}],
                    "has_more": False,
                    "next_after_id": 42,
                }

        real_persist = self.m._persist

        def boom():
            raise OSError("batch persist fail")

        self.m._persist = boom
        with mock.patch.object(client_gui, "requests") as req:
            req.post.return_value = Page()
            req.RequestException = Exception
            out = self.m.drain_inbox(max_pages=1)
        self.assertFalse(out.get("ok"))
        self.assertEqual(acked, [])
        texts = [
            m.get("text")
            for c in (self.m.state.get("chats") or {}).values()
            for m in c.get("messages") or []
        ]
        self.assertNotIn("batch-msg", texts)

        self.m._persist = real_persist
        with mock.patch.object(client_gui, "requests") as req:
            req.post.return_value = Page()
            req.RequestException = Exception
            out = self.m.drain_inbox(max_pages=1)
        self.assertTrue(out.get("ok"))
        self.assertEqual(acked, [42])
        texts = [
            m.get("text")
            for c in (self.m.state.get("chats") or {}).values()
            for m in c.get("messages") or []
        ]
        self.assertEqual(texts.count("batch-msg"), 1)

    def test_account_transition_invalidates_drain(self):
        self.m._inbox_drain_lock = threading.Lock()
        self.m._session_gen = 1
        self.m.username = "bobgate"
        started = threading.Event()
        release = threading.Event()

        def slow_auth(*a, **k):
            started.set()
            release.wait(2)
            return {
                "username": "bobgate",
                "timestamp": 1,
                "nonce": "ab" * 16,
                "signature": "cd" * 32,
                "after_id": 0,
            }

        self.m._relay_auth = slow_auth
        with mock.patch.object(client_gui, "requests") as req:
            req.post.return_value = type(
                "R",
                (),
                {"status_code": 200, "json": lambda self: {"messages": [], "has_more": False}},
            )()
            req.RequestException = Exception
            t = threading.Thread(target=self.m.drain_inbox, daemon=True)
            t.start()
            self.assertTrue(started.wait(2))
            self.m._session_gen += 1
            self.m.username = "otheruser"
            release.set()
            t.join(2)
        # Lock released; second drain can run under new session.
        self.assertTrue(self.m._inbox_drain_lock.acquire(blocking=False))
        self.m._inbox_drain_lock.release()


class TestStableSendIdempotency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)

    def setUp(self):
        server.reset_rate_limits()

    def test_lost_response_retry_same_envelope(self):
        alice, alice_pubs = _register(self.client, "stablesendalice")
        bob, bob_pubs = _register(self.client, "stablesendbob")
        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m.lock = threading.RLock()
        m.username = "stablesendalice"
        m.keys = alice
        m.passphrase = "x"
        m._key_session = None
        m.state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {
                "stablesendbob": {
                    "fingerprint": pq_identity.public_fingerprint(bob_pubs),
                    "public_keys": bob_pubs,
                    "confirmed": True,
                }
            },
            "pending_outbox": {},
        }
        m.events = __import__("queue").Queue()
        m._emit = lambda e: None
        m._persist = lambda: None
        m.lookup = lambda username, trust_if_new=True: {
            "ok": True,
            "username": "stablesendbob",
            "public_keys": bob_pubs,
            "fingerprint": pq_identity.public_fingerprint(bob_pubs),
        }
        packed = protocol.pack_direct("stable")
        op_key = "dm:test:1"
        sealed_holder = {}
        phase = {"n": 0}

        def post(url, json=None, timeout=None):
            phase["n"] += 1
            if phase["n"] == 1:
                sealed_holder["payload"] = json["payload"]
                r = self.client.post("/send", json=json)
                self.assertEqual(r.status_code, 200, r.text)
                sealed_holder["id"] = r.json()["id"]
                raise requests_exc("response lost")
            return self.client.post("/send", json=json)

        requests_exc = type("RequestException", (Exception,), {})
        with mock.patch.object(client_gui, "requests") as req:
            req.post.side_effect = post
            req.RequestException = requests_exc
            first = m._send_envelope("stablesendbob", packed, op_key=op_key)
            self.assertFalse(first.get("ok"))
            self.assertEqual(first.get("code"), "ambiguous")
            second = m._send_envelope(
                "stablesendbob", packed, op_key=op_key, sealed=first["payload"]
            )
        self.assertTrue(second.get("ok"), second)
        self.assertEqual(second.get("id"), sealed_holder["id"])
        self.assertEqual(
            first["payload"]["msg_nonce"], sealed_holder["payload"]["msg_nonce"]
        )
        auth = pq_auth.auth_payload(
            "stablesendbob", bob["sig"]["secret_seed"], purpose="inbox"
        )
        msgs = self.client.post("/inbox", json=auth).json()["messages"]
        self.assertEqual(sum(1 for x in msgs if x["id"] == sealed_holder["id"]), 1)


class TestGroupRestartPersistence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.db.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.db.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)

    def test_membership_partial_persist_reload_retry(self):
        data_dir = tempfile.mkdtemp()
        old = client_gui.DATA_DIR
        client_gui.DATA_DIR = data_dir
        try:
            alice, alice_pubs = _register(self.client, "resta")
            bob, bob_pubs = _register(self.client, "restb")
            carol, carol_pubs = _register(self.client, "restc")
            pubs = {
                "resta": alice_pubs,
                "restb": bob_pubs,
                "restc": carol_pubs,
            }
            passphrase = "restart-pass"

            def make(name, keys):
                m = client_gui.Messenger.__new__(client_gui.Messenger)
                m.lock = threading.RLock()
                m.username = name
                m.keys = keys
                m.passphrase = passphrase
                m._key_session = None
                m.state = {
                    "seen": [],
                    "rejected": [],
                    "chats": {},
                    "tofu": {},
                    "pending_membership": {},
                    "pending_outbox": {},
                }
                m.events = __import__("queue").Queue()
                m._emit = lambda e: None
                m.call = None
                m.active_chat = None
                for peer, p in pubs.items():
                    if peer == name:
                        continue
                    m.state["tofu"][peer] = {
                        "fingerprint": pq_identity.public_fingerprint(p),
                        "public_keys": p,
                        "confirmed": True,
                    }
                m.lookup = lambda username, trust_if_new=True, _m=m: {
                    "ok": True,
                    "username": protocol.normalize_username(username),
                    "public_keys": _m.state["tofu"][
                        protocol.normalize_username(username)
                    ]["public_keys"],
                    "fingerprint": _m.state["tofu"][
                        protocol.normalize_username(username)
                    ]["fingerprint"],
                }
                return m

            ma = make("resta", alice)
            with mock.patch.object(client_gui, "requests") as req:
                req.post.side_effect = lambda url, json=None, timeout=None: self.client.post(
                    "/send", json=json
                )
                req.RequestException = Exception
                created = ma.create_group("RestartG", "restb restc")
                self.assertTrue(created.get("ok"), created)
                ma.active_chat = created["id"]

                real_send = ma._send_envelope
                calls = {"n": 0}

                def flaky(to_user, plaintext, scheme=None, *, op_key=None, sealed=None):
                    calls["n"] += 1
                    if calls["n"] == 2:
                        if sealed is None:
                            looked = ma.lookup(to_user)
                            sealed, err = pq_client.seal_message(
                                plaintext,
                                sender_keys=ma.keys,
                                recipient_pubs=looked["public_keys"],
                                sender=ma.username,
                                recipient=looked["username"],
                            )
                            self.assertIsNone(err)
                        if op_key:
                            ma._remember_outbox(op_key, to_user, sealed)
                        return {
                            "ok": False,
                            "error": "forced",
                            "code": "ambiguous",
                            "payload": sealed,
                        }
                    return real_send(
                        to_user, plaintext, scheme, op_key=op_key, sealed=sealed
                    )

                ma._send_envelope = flaky
                removed = ma.remove_from_group("restc")
                self.assertFalse(removed.get("ok"))
                self.assertEqual(removed.get("code"), "partial")
                self.assertTrue(ma.state.get("pending_membership"))
                # Production persist into isolated DATA_DIR keyfile.
                client_gui.Messenger._persist(ma)

            # Destroy sender instance; reload from encrypted keyfile.
            path = client_gui._key_path("resta")
            _u, keys, _, state, sess = keyfile.load_keyfile(
                path, passphrase, require_encrypted=True
            )
            ma2 = client_gui.Messenger.__new__(client_gui.Messenger)
            ma2.lock = threading.RLock()
            ma2.username = "resta"
            ma2.keys = pq_client.deserialize_keys_from_keyfile(keys)
            ma2.passphrase = passphrase
            ma2._key_session = sess
            ma2.state = state
            ma2.events = __import__("queue").Queue()
            ma2._emit = lambda e: None
            ma2.call = None
            ma2.lookup = lambda username, trust_if_new=True: {
                "ok": True,
                "username": protocol.normalize_username(username),
                "public_keys": ma2.state["tofu"][protocol.normalize_username(username)][
                    "public_keys"
                ],
                "fingerprint": ma2.state["tofu"][protocol.normalize_username(username)][
                    "fingerprint"
                ],
            }
            self.assertTrue(ma2.state.get("pending_membership"))

            with mock.patch.object(client_gui, "requests") as req:
                req.post.side_effect = lambda url, json=None, timeout=None: self.client.post(
                    "/send", json=json
                )
                req.RequestException = Exception
                retry = ma2.retry_pending_membership()
            self.assertTrue(retry.get("ok"), retry)
            self.assertFalse(ma2.state.get("pending_membership"))

            # Recipients drain.
            def drain(name, ident):
                m = client_gui.Messenger.__new__(client_gui.Messenger)
                m.lock = threading.RLock()
                m.username = name
                m.keys = ident
                m.passphrase = "x"
                m._key_session = None
                m.state = {
                    "seen": [],
                    "rejected": [],
                    "chats": {},
                    "tofu": {
                        "resta": {
                            "fingerprint": pq_identity.public_fingerprint(alice_pubs),
                            "public_keys": alice_pubs,
                            "confirmed": True,
                        }
                    },
                }
                m.events = __import__("queue").Queue()
                m._emit = lambda e: None
                m._persist = lambda: None
                m.call = None
                m.lookup = lambda username, trust_if_new=True: {
                    "ok": True,
                    "username": "resta",
                    "public_keys": alice_pubs,
                    "fingerprint": pq_identity.public_fingerprint(alice_pubs),
                }
                auth = pq_auth.auth_payload(
                    name, ident["sig"]["secret_seed"], purpose="inbox"
                )
                body = self.client.post("/inbox", json=auth).json()
                for item in body.get("messages") or []:
                    m._ingest(item["from"], item["payload"], persist=False)
                return m

            mb = drain("restb", bob)
            mc = drain("restc", carol)
            gid = created["id"]
            self.assertIn(gid, mb.state["chats"])
            self.assertTrue(mc.state["chats"][gid].get("left"))
            # Inbox should not contain duplicate membership updates for bob beyond epochs.
            bob_auth = pq_auth.auth_payload(
                "restb", bob["sig"]["secret_seed"], purpose="inbox"
            )
            # After drain without ack messages remain; count unique payloads by nonce.
            remaining = self.client.post("/inbox", json=bob_auth).json()["messages"]
            nonces = [pq_client.envelope_replay_id(x["payload"]) for x in remaining]
            self.assertEqual(len(nonces), len(set(nonces)))
        finally:
            client_gui.DATA_DIR = old


if __name__ == "__main__":
    unittest.main()
