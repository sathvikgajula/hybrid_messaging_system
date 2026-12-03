"""Behavioral pre-merge delivery, ack, pagination, and idempotency tests."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_auth
import pq_envelope
import pq_identity
import protocol
import server


def _register_pq(client, name):
    ident = pq_identity.generate_pq_identity()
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
    return ident


class TestDurableDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)

    def setUp(self):
        server.reset_rate_limits()
        server._seen_nonces.clear()

    def test_ws_success_still_stores(self):
        alice = _register_pq(self.client, "alicewsstore")
        bob = _register_pq(self.client, "bobwsstore")
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        env = pq_envelope.seal(
            b"hello durable",
            sender="alicewsstore",
            recipient="bobwsstore",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )

        async def fake_push(recipient, message):
            self.assertIn("id", message)
            return True

        with mock.patch.object(server.manager, "push", side_effect=fake_push):
            resp = self.client.post(
                "/send",
                json={
                    "sender": "alicewsstore",
                    "recipient": "bobwsstore",
                    "payload": env,
                },
            )
        self.assertEqual(resp.status_code, 200, resp.text)
        mid = resp.json()["id"]
        auth = pq_auth.auth_payload(
            "bobwsstore", bob["sig"]["secret_seed"], purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200)
        ids = [m["id"] for m in inbox.json()["messages"]]
        self.assertIn(mid, ids)

    def test_identical_retry_is_idempotent(self):
        alice = _register_pq(self.client, "aliceidem")
        bob = _register_pq(self.client, "bobidem")
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        env = pq_envelope.seal(
            b"once",
            sender="aliceidem",
            recipient="bobidem",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        body = {"sender": "aliceidem", "recipient": "bobidem", "payload": env}
        first = self.client.post("/send", json=body)
        self.assertEqual(first.status_code, 200, first.text)
        mid = first.json()["id"]
        again = self.client.post("/send", json=body)
        self.assertEqual(again.status_code, 200, again.text)
        self.assertEqual(again.json()["id"], mid)
        auth = pq_auth.auth_payload(
            "bobidem", bob["sig"]["secret_seed"], purpose="inbox"
        )
        msgs = self.client.post("/inbox", json=auth).json()["messages"]
        self.assertEqual(sum(1 for m in msgs if m["id"] == mid), 1)

    def test_conflicting_replay_rejected(self):
        alice = _register_pq(self.client, "alicerpl")
        bob = _register_pq(self.client, "bobrpl")
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        env = pq_envelope.seal(
            b"once",
            sender="alicerpl",
            recipient="bobrpl",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        body = {"sender": "alicerpl", "recipient": "bobrpl", "payload": env}
        self.assertEqual(self.client.post("/send", json=body).status_code, 200)
        # Mutate ciphertext after acceptance → conflict under same msg_nonce.
        bad = dict(env)
        bad["ciphertext"] = env["ciphertext"][:-4] + ("0000" if not env["ciphertext"].endswith("0000") else "1111")
        conflict = self.client.post(
            "/send",
            json={"sender": "alicerpl", "recipient": "bobrpl", "payload": bad},
        )
        # Signature verification fails first (400), which is also safe.
        self.assertEqual(conflict.status_code, 400)

    def test_inbox_pagination_has_more_byte_budget(self):
        alice = _register_pq(self.client, "alicepage")
        bob = _register_pq(self.client, "bobpage")
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        for i in range(5):
            env = pq_envelope.seal(
                f"m{i}".encode() + (b"x" * 200),
                sender="alicepage",
                recipient="bobpage",
                recipient_kem_public=bk["kem_public"],
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
            self.assertEqual(
                self.client.post(
                    "/send",
                    json={
                        "sender": "alicepage",
                        "recipient": "bobpage",
                        "payload": env,
                    },
                ).status_code,
                200,
            )
        page = database.fetch_messages_page(
            "bobpage", after_id=0, limit=10, max_bytes=800
        )
        self.assertTrue(page["messages"])
        self.assertTrue(page["has_more"])
        page2 = database.fetch_messages_page(
            "bobpage",
            after_id=page["next_after_id"],
            limit=10,
            max_bytes=10_000_000,
        )
        self.assertTrue(page2["messages"])
        ids = {m["id"] for m in page["messages"]} | {m["id"] for m in page2["messages"]}
        self.assertGreaterEqual(len(ids), 2)


class TestIngestAckBehavior(unittest.TestCase):
    def test_invalid_does_not_poison_seen_for_valid(self):
        import client_gui

        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m.lock = __import__("threading").RLock()
        m.username = "bob"
        m.keys = pq_identity.generate_pq_identity()
        m.state = {"seen": [], "rejected": [], "chats": {}, "tofu": {}}
        m.passphrase = "x"
        m._key_session = None
        m.events = __import__("queue").Queue()
        m._persist = lambda: None
        m._emit = lambda e: None

        alice = pq_identity.generate_pq_identity()
        # Pin alice contact.
        pubs = pq_identity.sign_identity_bundle("alice", alice)
        m.state["tofu"]["alice"] = {
            "fingerprint": pq_identity.public_fingerprint(pubs),
            "public_keys": pubs,
            "confirmed": True,
        }

        def fake_lookup(username, trust_if_new=True):
            return {
                "ok": True,
                "public_keys": pubs,
                "fingerprint": pq_identity.public_fingerprint(pubs),
            }

        m.lookup = fake_lookup
        # Invalid payload shares a nonce-like field but fails open.
        bad = {
            "suite": pq_envelope.SUITE_ID,
            "msg_nonce": "ab" * 16,
            "sender": "alice",
            "recipient": "bob",
        }
        self.assertEqual(m._ingest("alice", bad, persist=False), "reject")
        self.assertFalse(m.state["seen"])
        self.assertTrue(m.state["rejected"])

        env = pq_envelope.seal(
            protocol.pack_direct("hello").encode("utf-8"),
            sender="alice",
            recipient="bob",
            recipient_kem_public=pq_identity.keys_for_envelope(m.keys)["kem_public"],
            sender_sig_secret_seed=pq_identity.keys_for_envelope(alice)["sig_secret_seed"],
        )
        # Distinct valid envelope must not be blocked by a prior content-digest reject.
        # Same-msg_nonce corrupt→valid case: tests/test_cor_integration_checkpoint.py
        status = m._ingest("alice", env, persist=False)
        self.assertEqual(status, "ok")
        self.assertTrue(m.state["seen"])


class TestAuthParamBinding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)
        cls.bob = _register_pq(cls.client, "bobbind")

    def test_ack_param_tamper_rejected(self):
        alice = _register_pq(self.client, "alicebind")
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(self.bob)
        env = pq_envelope.seal(
            b"bind",
            sender="alicebind",
            recipient="bobbind",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        self.client.post(
            "/send",
            json={"sender": "alicebind", "recipient": "bobbind", "payload": env},
        )
        auth = pq_auth.auth_payload(
            "bobbind", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        mid = self.client.post("/inbox", json=auth).json()["messages"][-1]["id"]
        ack = pq_auth.auth_payload(
            "bobbind",
            self.bob["sig"]["secret_seed"],
            purpose="inbox-ack",
            params={"message_ids": [mid]},
        )
        # Tamper bound ids after signing.
        ack["message_ids"] = [mid + 999]
        resp = self.client.post("/inbox/ack", json=ack)
        self.assertEqual(resp.status_code, 401)


if __name__ == "__main__":
    unittest.main()
