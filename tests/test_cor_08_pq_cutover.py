"""COR-08: PQ-required operational cutover — signup, register, and messaging."""
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import client_gui
import database
import pq_client
import pq_envelope
import pq_identity
import protocol
import server
from tests.conftest import seed_classical_account


class TestCor08DefaultSuite(unittest.TestCase):
    def tearDown(self):
        os.environ.pop(pq_client.DEFAULT_SUITE_ENV, None)
        os.environ.pop(pq_client.ALLOW_CLASSICAL_SIGNUP_ENV, None)
        os.environ.pop(pq_client.ALLOW_CLASSICAL_MESSAGING_ENV, None)
        os.environ.pop(pq_client.EDUCATIONAL_RELAY_ENV, None)

    def test_default_is_pq_even_with_legacy_env(self):
        os.environ.pop(pq_client.ALLOW_CLASSICAL_SIGNUP_ENV, None)
        os.environ[pq_client.DEFAULT_SUITE_ENV] = "rsa"
        self.assertEqual(pq_client.default_suite_id(), pq_client.SUITE_PQ)

    def test_classical_signup_requires_explicit_allow(self):
        os.environ[pq_client.ALLOW_CLASSICAL_SIGNUP_ENV] = "1"
        os.environ[pq_client.DEFAULT_SUITE_ENV] = "rsa"
        self.assertEqual(pq_client.default_suite_id(), "rsa")

    def test_messaging_allow_distinct_from_signup(self):
        os.environ.pop(pq_client.ALLOW_CLASSICAL_MESSAGING_ENV, None)
        os.environ.pop(pq_client.EDUCATIONAL_RELAY_ENV, None)
        os.environ[pq_client.ALLOW_CLASSICAL_SIGNUP_ENV] = "1"
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        # Signup allow alone does not authorize sealing.
        self.assertIsNotNone(
            pq_client.require_pq_operational_keys(classical, context="send")
        )

    def test_messaging_requires_educational_flag(self):
        os.environ[pq_client.ALLOW_CLASSICAL_MESSAGING_ENV] = "1"
        os.environ.pop(pq_client.EDUCATIONAL_RELAY_ENV, None)
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        self.assertIsNotNone(
            pq_client.require_pq_operational_keys(classical, context="send")
        )


class TestCor08OperationalMessaging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        os.environ.pop("SEALED_ALLOW_CLASSICAL_REGISTER", None)
        os.environ.pop("SEALED_ALLOW_CLASSICAL_MESSAGING", None)
        os.environ.pop("SEALED_EDUCATIONAL_RELAY", None)
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)
        cls.alice_pq = pq_identity.generate_pq_identity()
        cls.bob_pq = pq_identity.generate_pq_identity()
        for name, ident in (("cutalice", cls.alice_pq), ("cutbobby", cls.bob_pq)):
            body = pq_client.register_body(name, ident)
            r = cls.client.post("/register", json=body)
            assert r.status_code == 200, r.text
        cls.rsa_a, _, _ = seed_classical_account("cutrsaa")
        cls.rsa_b, _, _ = seed_classical_account("cutrsab")

    def tearDown(self):
        os.environ.pop("SEALED_ALLOW_CLASSICAL_REGISTER", None)
        os.environ.pop("SEALED_ALLOW_CLASSICAL_MESSAGING", None)
        os.environ.pop("SEALED_EDUCATIONAL_RELAY", None)
        server.reset_rate_limits()

    def test_pq_register_ok(self):
        ident = pq_identity.generate_pq_identity()
        body = pq_client.register_body("cutpqnew", ident)
        self.assertEqual(self.client.post("/register", json=body).status_code, 200)

    def test_rsa_register_rejected_by_default(self):
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("cutrsanew", classical)
        resp = self.client.post(
            "/register",
            json={"username": "cutrsanew", "public_keys": pubs, "identity_sig": sig},
        )
        self.assertEqual(resp.status_code, 400)

    def test_rsa_register_with_allow(self):
        os.environ["SEALED_ALLOW_CLASSICAL_REGISTER"] = "1"
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("cutrsaedu", classical)
        resp = self.client.post(
            "/register",
            json={"username": "cutrsaedu", "public_keys": pubs, "identity_sig": sig},
        )
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_http_classical_send_rejected(self):
        pubs_b = protocol.public_keys_from(self.rsa_b)
        payload = protocol.hybrid_encrypt(
            "nope", self.rsa_a, pubs_b, "rsa", "cutrsaa", "cutrsab"
        )
        resp = self.client.post(
            "/send",
            json={"sender": "cutrsaa", "recipient": "cutrsab", "payload": payload},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIn("migrate", resp.json()["detail"].lower())

    def test_http_classical_send_messaging_alone_insufficient(self):
        os.environ["SEALED_ALLOW_CLASSICAL_MESSAGING"] = "1"
        os.environ.pop("SEALED_EDUCATIONAL_RELAY", None)
        pubs_b = protocol.public_keys_from(self.rsa_b)
        payload = protocol.hybrid_encrypt(
            "nope", self.rsa_a, pubs_b, "rsa", "cutrsaa", "cutrsab"
        )
        resp = self.client.post(
            "/send",
            json={"sender": "cutrsaa", "recipient": "cutrsab", "payload": payload},
        )
        self.assertEqual(resp.status_code, 403)

    def test_http_classical_send_allowed_when_enabled(self):
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_ALLOW_CLASSICAL_MESSAGING"] = "1"
        pubs_b = protocol.public_keys_from(self.rsa_b)
        payload = protocol.hybrid_encrypt(
            "edu", self.rsa_a, pubs_b, "rsa", "cutrsaa", "cutrsab"
        )
        resp = self.client.post(
            "/send",
            json={"sender": "cutrsaa", "recipient": "cutrsab", "payload": payload},
        )
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_ws_classical_send_rejected(self):
        auth = protocol.inbox_auth_payload(
            "cutrsaa", self.rsa_a["rsa"]["priv"], purpose="ws"
        )
        pubs_b = protocol.public_keys_from(self.rsa_b)
        payload = protocol.hybrid_encrypt(
            "ws-nope", self.rsa_a, pubs_b, "rsa", "cutrsaa", "cutrsab"
        )
        with self.client.websocket_connect("/ws") as ws:
            ws.send_json({"type": "auth", **auth})
            self.assertEqual(ws.receive_json()["type"], "ok")
            ws.send_json({"type": "send", "to": "cutrsab", "payload": payload})
            msg = ws.receive_json()
            self.assertEqual(msg.get("type"), "error")
            self.assertIn("migrate", (msg.get("detail") or "").lower())

    def test_client_seal_classical_blocked(self):
        pubs_b = protocol.public_keys_from(self.rsa_b)
        env, err = pq_client.seal_message(
            "x",
            sender_keys=self.rsa_a,
            recipient_pubs=pubs_b,
            sender="cutrsaa",
            recipient="cutrsab",
        )
        self.assertIsNone(env)
        self.assertIn("sealed-pq-v1", err)

    def test_gui_send_migrate_required(self):
        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m.lock = threading.RLock()
        m.username = "cutrsaa"
        m.keys = self.rsa_a
        m.state = {"tofu": {}, "chats": {}, "seen": [], "pending_outbox": {}}
        m.lookup = lambda u, trust_if_new=True: {
            "ok": True,
            "username": "cutrsab",
            "public_keys": protocol.public_keys_from(self.rsa_b),
            "fingerprint": "00",
        }
        out = m._send_envelope("cutrsab", protocol.pack_direct("hi"))
        self.assertFalse(out.get("ok"))
        self.assertEqual(out.get("code"), pq_client.MIGRATE_REQUIRED)

    def test_mixed_suite_still_rejected(self):
        ak = pq_identity.keys_for_envelope(self.alice_pq)
        # PQ sender to classical recipient
        env = pq_envelope.seal(
            b"x",
            sender="cutalice",
            recipient="cutrsaa",
            recipient_kem_public=ak["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        resp = self.client.post(
            "/send",
            json={"sender": "cutalice", "recipient": "cutrsaa", "payload": env},
        )
        self.assertEqual(resp.status_code, 400)

    def test_pq_send_still_works(self):
        ak = pq_identity.keys_for_envelope(self.alice_pq)
        bk = pq_identity.keys_for_envelope(self.bob_pq)
        env = pq_envelope.seal(
            b"pq-ok",
            sender="cutalice",
            recipient="cutbobby",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        resp = self.client.post(
            "/send",
            json={"sender": "cutalice", "recipient": "cutbobby", "payload": env},
        )
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_classical_can_still_migrate(self):
        classical, _, _ = seed_classical_account("cutmig")
        new_id = pq_identity.generate_pq_identity()
        body = pq_client.register_body("cutmig", new_id)
        pq_fp = pq_identity.public_fingerprint(body["public_keys"])
        auth = protocol.migrate_pq_authorization(
            "cutmig", classical["rsa"]["priv"], pq_fp
        )
        resp = self.client.post(
            "/identity/migrate-pq",
            json={
                "username": "cutmig",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"],
                "classical_signature": auth["classical_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_classical_inbox_auth_still_works(self):
        """Historical recovery: classical accounts may still authenticate for inbox."""
        auth = protocol.inbox_auth_payload(
            "cutrsaa", self.rsa_a["rsa"]["priv"], purpose="inbox"
        )
        resp = self.client.post("/inbox", json=auth)
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_open_historical_classical_still_works(self):
        """Decrypt of prior classical ciphertext remains available locally."""
        pubs_b = protocol.public_keys_from(self.rsa_b)
        # Educational seal under allow, then open without allow (recovery).
        os.environ[pq_client.EDUCATIONAL_RELAY_ENV] = "1"
        os.environ[pq_client.ALLOW_CLASSICAL_MESSAGING_ENV] = "1"
        try:
            env, err = pq_client.seal_message(
                "old",
                sender_keys=self.rsa_a,
                recipient_pubs=pubs_b,
                sender="cutrsaa",
                recipient="cutrsab",
            )
        finally:
            os.environ.pop(pq_client.ALLOW_CLASSICAL_MESSAGING_ENV, None)
            os.environ.pop(pq_client.EDUCATIONAL_RELAY_ENV, None)
        self.assertIsNone(err)
        pt, ok, reason = pq_client.open_message(
            env,
            recipient_keys=self.rsa_b,
            sender_pubs=protocol.public_keys_from(self.rsa_a),
            expected_recipient="cutrsab",
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, "old")


if __name__ == "__main__":
    unittest.main()
