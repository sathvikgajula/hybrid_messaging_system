"""COR-04: non-destructive inbox + authenticated ack + durable msg replay."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_auth
import pq_envelope
import pq_identity
import protocol


class TestCorDurableAck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient
        import server

        cls.client = TestClient(server.app)
        cls.alice = pq_identity.generate_pq_identity()
        cls.bob = pq_identity.generate_pq_identity()
        for name, ident in (("aliceack", cls.alice), ("bobbyack", cls.bob)):
            bundle = pq_identity.sign_identity_bundle(name, ident)
            r = cls.client.post(
                "/register",
                json={
                    "username": name,
                    "public_keys": bundle,
                    "identity_sig": bundle["signature"],
                },
            )
            assert r.status_code == 200, r.text

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.tmp.name)

    def _seal(self):
        ak = pq_identity.keys_for_envelope(self.alice)
        bk = pq_identity.keys_for_envelope(self.bob)
        return pq_envelope.seal(
            b"durable",
            sender="aliceack",
            recipient="bobbyack",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )

    def test_inbox_preserves_until_ack(self):
        env = self._seal()
        send = self.client.post(
            "/send",
            json={"sender": "aliceack", "recipient": "bobbyack", "payload": env},
        )
        self.assertEqual(send.status_code, 200, send.text)

        auth1 = pq_auth.auth_payload(
            "bobbyack", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        inbox1 = self.client.post("/inbox", json=auth1)
        self.assertEqual(inbox1.status_code, 200)
        msgs = inbox1.json()["messages"]
        self.assertTrue(msgs)
        mid = msgs[0]["id"]

        auth2 = pq_auth.auth_payload(
            "bobbyack", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        inbox2 = self.client.post("/inbox", json=auth2)
        self.assertEqual(inbox2.status_code, 200)
        self.assertTrue(any(m["id"] == mid for m in inbox2.json()["messages"]))

        ack = pq_auth.auth_payload(
            "bobbyack",
            self.bob["sig"]["secret_seed"],
            purpose="inbox-ack",
            params={"message_ids": [mid]},
        )
        acked = self.client.post("/inbox/ack", json=ack)
        self.assertEqual(acked.status_code, 200, acked.text)
        self.assertEqual(acked.json()["deleted"], 1)

        auth3 = pq_auth.auth_payload(
            "bobbyack", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        inbox3 = self.client.post("/inbox", json=auth3)
        self.assertFalse(any(m["id"] == mid for m in inbox3.json()["messages"]))

    def test_foreign_ack_cannot_delete(self):
        env = self._seal()
        send = self.client.post(
            "/send",
            json={"sender": "aliceack", "recipient": "bobbyack", "payload": env},
        )
        self.assertEqual(send.status_code, 200, send.text)
        auth = pq_auth.auth_payload(
            "bobbyack", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        mid = self.client.post("/inbox", json=auth).json()["messages"][-1]["id"]

        # Alice authenticates as herself but tries bob's message id.
        evil = pq_auth.auth_payload(
            "aliceack",
            self.alice["sig"]["secret_seed"],
            purpose="inbox-ack",
            params={"message_ids": [mid]},
        )
        resp = self.client.post("/inbox/ack", json=evil)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["deleted"], 0)

        still = pq_auth.auth_payload(
            "bobbyack", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        msgs = self.client.post("/inbox", json=still).json()["messages"]
        self.assertTrue(any(m["id"] == mid for m in msgs))

    def test_message_replay_survives_memory_clear(self):
        import server

        env = self._seal()
        send = self.client.post(
            "/send",
            json={"sender": "aliceack", "recipient": "bobbyack", "payload": env},
        )
        self.assertEqual(send.status_code, 200, send.text)
        mid = send.json()["id"]
        # Clear process-local auth cache; durable msg nonce still idempotent.
        server._seen_nonces.clear()
        replay = self.client.post(
            "/send",
            json={"sender": "aliceack", "recipient": "bobbyack", "payload": env},
        )
        self.assertEqual(replay.status_code, 200, replay.text)
        self.assertEqual(replay.json()["id"], mid)


if __name__ == "__main__":
    unittest.main()
