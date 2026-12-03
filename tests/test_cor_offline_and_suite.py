"""Regression tests for COR-02 suite policy and COR-03 offline open (Priority A)."""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_envelope
import pq_identity
import protocol


class TestCorOfflineOpen(unittest.TestCase):
    def test_open_after_auth_window_still_ok(self):
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        t0 = 1_700_000_000
        with patch("pq_envelope.time.time", return_value=float(t0)):
            env = pq_envelope.seal(
                b"queued offline",
                sender="alice",
                recipient="bobby",
                recipient_kem_public=bk["kem_public"],
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
        # Far beyond AUTH_WINDOW (300s), within MESSAGE_MAX_AGE.
        with patch("pq_envelope.time.time", return_value=float(t0 + 3600)):
            pt, ok, reason = pq_envelope.open_envelope(
                env,
                expected_recipient="bobby",
                recipient_kem_secret_seed=bk["kem_secret_seed"],
                sender_sig_public=ak["sig_public"],
            )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, b"queued offline")

    def test_relay_still_rejects_stale_submission(self):
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        t0 = 1_700_000_000
        with patch("pq_envelope.time.time", return_value=float(t0)):
            env = pq_envelope.seal(
                b"late submit",
                sender="alice",
                recipient="bobby",
                recipient_kem_public=bk["kem_public"],
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
        with patch("pq_envelope.time.time", return_value=float(t0 + 360)):
            ok, reason = pq_envelope.verify_send_envelope(
                "alice", "bobby", env, ak["sig_public"]
            )
        self.assertFalse(ok)
        self.assertEqual(reason, "stale timestamp")

    def test_bool_version_rejected(self):
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        env = pq_envelope.seal(
            b"x",
            sender="alice",
            recipient="bobby",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        env["v"] = True  # bool subclass of int — must not coerce to 1
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bobby",
            recipient_kem_secret_seed=bk["kem_secret_seed"],
            sender_sig_public=ak["sig_public"],
        )
        self.assertFalse(ok)

    def test_duplicate_json_fields_rejected(self):
        raw = '{"v":1,"v":2,"suite":"sealed-pq-v1"}'
        with self.assertRaises(ValueError):
            pq_envelope.loads(raw)

    def test_open_at_retention_boundaries(self):
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        t0 = 1_700_000_000
        delays = [60, 300, 1800, 3600, 86400, 3 * 86400]
        with patch("pq_envelope.time.time", return_value=float(t0)):
            env = pq_envelope.seal(
                b"retain me",
                sender="alice",
                recipient="bobby",
                recipient_kem_public=bk["kem_public"],
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
        for delay in delays:
            with self.subTest(delay=delay):
                with patch("pq_envelope.time.time", return_value=float(t0 + delay)):
                    pt, ok, reason = pq_envelope.open_envelope(
                        env,
                        expected_recipient="bobby",
                        recipient_kem_secret_seed=bk["kem_secret_seed"],
                        sender_sig_public=ak["sig_public"],
                    )
                self.assertTrue(ok, f"delay={delay}: {reason}")
                self.assertEqual(pt, b"retain me")
        # Past retention: fail closed.
        with patch(
            "pq_envelope.time.time",
            return_value=float(t0 + protocol.MESSAGE_MAX_AGE_SECONDS + 1),
        ):
            _pt, ok, reason = pq_envelope.open_envelope(
                env,
                expected_recipient="bobby",
                recipient_kem_secret_seed=bk["kem_secret_seed"],
                sender_sig_public=ak["sig_public"],
            )
        self.assertFalse(ok)
        self.assertEqual(reason, "expired message")


class TestCorRelaySuitePolicy(unittest.TestCase):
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
        cls.pq = pq_identity.generate_pq_identity()
        cls.bundle = pq_identity.sign_identity_bundle("pquserxx", cls.pq)
        r = cls.client.post(
            "/register",
            json={
                "username": "pquserxx",
                "public_keys": cls.bundle,
                "identity_sig": cls.bundle["signature"],
            },
        )
        assert r.status_code == 200, r.text
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("rsauserx", classical)
        r2 = cls.client.post(
            "/register",
            json={"username": "rsauserx", "public_keys": pubs, "identity_sig": sig},
        )
        assert r2.status_code == 200, r2.text
        cls.classical = classical

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.tmp.name)

    def test_pq_to_classical_rejected(self):
        classical_pubs = protocol.public_keys_from(self.classical)
        # Seal toward classical recipient pubs is refused by pq_client; craft PQ env to rsa user.
        bob = pq_identity.generate_pq_identity()
        env = pq_envelope.seal(
            b"nope",
            sender="pquserxx",
            recipient="rsauserx",
            recipient_kem_public=bob["kem"]["public"],
            sender_sig_secret_seed=self.pq["sig"]["secret_seed"],
        )
        send = self.client.post(
            "/send",
            json={"sender": "pquserxx", "recipient": "rsauserx", "payload": env},
        )
        self.assertEqual(send.status_code, 400)
        self.assertIn("classical", send.json()["detail"].lower())

    def test_classical_to_pq_rejected(self):
        payload = protocol.hybrid_encrypt(
            "nope",
            self.classical,
            protocol.public_keys_from(self.classical),
            "rsa",
            "rsauserx",
            "pquserxx",
        )
        send = self.client.post(
            "/send",
            json={"sender": "rsauserx", "recipient": "pquserxx", "payload": payload},
        )
        self.assertEqual(send.status_code, 400)
        self.assertIn("pq", send.json()["detail"].lower())

    def test_http_send_rejects_duplicate_fields(self):
        raw = (
            b'{"sender":"pquserxx","sender":"evil","recipient":"pquserxx",'
            b'"payload":{}}'
        )
        send = self.client.post(
            "/send",
            content=raw,
            headers={"content-type": "application/json"},
        )
        self.assertEqual(send.status_code, 400)
        self.assertIn("duplicate", send.json()["detail"].lower())


if __name__ == "__main__":
    unittest.main()
