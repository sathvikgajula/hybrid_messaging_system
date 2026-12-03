"""Relay integration tests for PQ register/auth/send (#15)."""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import protocol
import pq_auth
import pq_envelope
import pq_identity


class TestPqRelay(unittest.TestCase):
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
        cls.alice_id = pq_identity.generate_pq_identity()
        cls.bob_id = pq_identity.generate_pq_identity()
        cls.alice_bundle = pq_identity.sign_identity_bundle("alicepq", cls.alice_id)
        cls.bob_bundle = pq_identity.sign_identity_bundle("bobpq", cls.bob_id)
        r1 = cls.client.post(
            "/register",
            json={
                "username": "alicepq",
                "public_keys": cls.alice_bundle,
                "identity_sig": cls.alice_bundle["signature"],
            },
        )
        r2 = cls.client.post(
            "/register",
            json={
                "username": "bobpq",
                "public_keys": cls.bob_bundle,
                "identity_sig": cls.bob_bundle["signature"],
            },
        )
        assert r1.status_code == 200, r1.text
        assert r2.status_code == 200, r2.text

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.tmp.name)
        for root, dirs, files in os.walk(cls.xftdir, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        os.rmdir(cls.xftdir)

    def test_keys_returns_pq_bundle(self):
        resp = self.client.get("/keys/alicepq")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["suite"], "sealed-pq-v1")
        self.assertTrue(pq_identity.verify_identity_bundle(body["public_keys"]))

    def test_inbox_auth_pq(self):
        auth = pq_auth.auth_payload(
            "bobpq", self.bob_id["sig"]["secret_seed"], purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200, inbox.text)

    def test_classical_auth_rejected_for_pq_user(self):
        # RSA auth transcript cannot authorize a PQ account.
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        fake = protocol.inbox_auth_payload(
            "alicepq", classical["rsa"]["priv"], purpose="inbox"
        )
        resp = self.client.post("/inbox", json=fake)
        self.assertEqual(resp.status_code, 401)

    def test_pq_auth_rejected_for_classical_user(self):
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("carolrsa", classical)
        reg = self.client.post(
            "/register",
            json={"username": "carolrsa", "public_keys": pubs, "identity_sig": sig},
        )
        self.assertEqual(reg.status_code, 200, reg.text)
        pq_try = pq_auth.auth_payload(
            "carolrsa", self.alice_id["sig"]["secret_seed"], purpose="inbox"
        )
        resp = self.client.post("/inbox", json=pq_try)
        self.assertEqual(resp.status_code, 401)

    def test_cross_purpose_pq_auth_rejected(self):
        inbox_auth = pq_auth.auth_payload(
            "alicepq", self.alice_id["sig"]["secret_seed"], purpose="inbox"
        )
        with patch.dict(
            os.environ,
            {"SEALED_TURN_HOST": "sealed.example.com", "SEALED_TURN_SECRET": "s" * 24},
        ):
            iced = self.client.post("/ice", json=inbox_auth)
        self.assertEqual(iced.status_code, 401)

    def test_send_pq_envelope_and_inbox(self):
        alice_keys = pq_identity.keys_for_envelope(self.alice_id)
        bob_keys = pq_identity.keys_for_envelope(self.bob_id)
        env = pq_envelope.seal(
            b"hello pq bob",
            sender="alicepq",
            recipient="bobpq",
            recipient_kem_public=bob_keys["kem_public"],
            sender_sig_secret_seed=alice_keys["sig_secret_seed"],
        )
        send = self.client.post(
            "/send",
            json={"sender": "alicepq", "recipient": "bobpq", "payload": env},
        )
        self.assertEqual(send.status_code, 200, send.text)
        auth = pq_auth.auth_payload(
            "bobpq", self.bob_id["sig"]["secret_seed"], purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200)
        messages = inbox.json()["messages"]
        self.assertTrue(any(m["payload"].get("suite") == "sealed-pq-v1" for m in messages))
        payload = next(m["payload"] for m in messages if m["from"] == "alicepq")
        pt, ok, reason = pq_envelope.open_envelope(
            payload,
            expected_recipient="bobpq",
            recipient_kem_secret_seed=bob_keys["kem_secret_seed"],
            sender_sig_public=alice_keys["sig_public"],
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, b"hello pq bob")

    def test_pq_user_cannot_send_classical_envelope(self):
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        # Register classical carol for recipient pubs — use bobpq as recipient but
        # alicepq tries to send rsa envelope (should fail closed).
        payload = protocol.hybrid_encrypt(
            "nope",
            classical,
            protocol.public_keys_from(classical),
            "rsa",
            "alicepq",
            "bobpq",
        )
        # Fix: hybrid_encrypt signs with classical keys but claims alicepq — server
        # will reject because PQ identity requires sealed-pq-v1 before sig check.
        send = self.client.post(
            "/send",
            json={"sender": "alicepq", "recipient": "bobpq", "payload": payload},
        )
        self.assertEqual(send.status_code, 400)
        self.assertIn("sealed-pq-v1", send.json()["detail"])


if __name__ == "__main__":
    unittest.main()
