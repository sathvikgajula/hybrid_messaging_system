"""Pre-merge: durable store-before-WS, ack gating, inbox bounds, replay atomicity."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_auth
import pq_client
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

    def test_replay_rejects_after_accept(self):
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
        again = self.client.post("/send", json=body)
        self.assertEqual(again.status_code, 400)

    def test_inbox_pagination_bound(self):
        alice = _register_pq(self.client, "alicepage")
        bob = _register_pq(self.client, "bobpage")
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        for i in range(3):
            env = pq_envelope.seal(
                f"m{i}".encode(),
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
        # Force tiny page via direct DB helper.
        page = database.fetch_messages("bobpage", after_id=0, limit=2, max_bytes=10_000_000)
        self.assertEqual(len(page), 2)
        page2 = database.fetch_messages(
            "bobpage", after_id=page[-1]["id"], limit=2, max_bytes=10_000_000
        )
        self.assertEqual(len(page2), 1)

    def test_accept_atomic_no_orphan_replay(self):
        # Capacity exhaustion fails closed without accepting the message.
        prev = database.MAX_REPLAY_ROWS
        database.MAX_REPLAY_ROWS = 1
        try:
            database.claim_replay_nonce("other", "a" * 32, 3600)
            with self.assertRaises(ValueError):
                database.accept_message(
                    "s",
                    "r",
                    {"x": 1},
                    "b" * 32,
                    ttl_seconds=3600,
                )
            self.assertEqual(database.inbox_usage("r")[0], 0)
        finally:
            database.MAX_REPLAY_ROWS = prev


class TestIngestAckGating(unittest.TestCase):
    def test_status_contract(self):
        # Lightweight contract: Messenger._ingest documents ackable statuses.
        import client_gui

        src = open(client_gui.__file__).read()
        self.assertIn('return "blocked"', src)
        self.assertIn('return "retry"', src)
        self.assertIn('status in ("ok", "duplicate", "reject")', src)


if __name__ == "__main__":
    unittest.main()
