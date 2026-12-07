"""Regression tests for COR-01/02/03: strict ingress, suite policy, offline TTL."""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_client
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

    def test_wire_json_numbers_must_follow_json_grammar(self):
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError):
                pq_envelope.loads('{"timestamp":' + token + '}')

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
        from tests.conftest import seed_classical_account

        classical, pubs, sig = seed_classical_account("rsauserx")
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

    def test_register_rejects_duplicate_fields(self):
        body = pq_client.register_body("dupregzz", self.pq)
        raw = (
            b'{"username":"dupregzz","username":"otherzzz","public_keys":'
            + json.dumps(body["public_keys"]).encode()
            + b',"identity_sig":"'
            + body["identity_sig"].encode()
            + b'"}'
        )
        resp = self.client.post(
            "/register",
            content=raw,
            headers={"content-type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("duplicate", resp.json()["detail"].lower())

    def test_inbox_rejects_duplicate_fields(self):
        auth = pq_client.relay_auth_payload(
            "pquserxx", self.pq, purpose="inbox"
        )
        raw = (
            b'{"username":"pquserxx","username":"eviluser","timestamp":'
            + str(auth["timestamp"]).encode()
            + b',"nonce":"'
            + auth["nonce"].encode()
            + b'","signature":"'
            + auth["signature"].encode()
            + b'"}'
        )
        resp = self.client.post(
            "/inbox",
            content=raw,
            headers={"content-type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("duplicate", resp.json()["detail"].lower())

    def test_inbox_ack_rejects_duplicate_fields(self):
        auth = pq_client.relay_auth_payload(
            "pquserxx",
            self.pq,
            purpose="inbox-ack",
            params={"message_ids": [1]},
        )
        raw = (
            b'{"username":"pquserxx","username":"eviluser","timestamp":'
            + str(auth["timestamp"]).encode()
            + b',"nonce":"'
            + auth["nonce"].encode()
            + b'","signature":"'
            + auth["signature"].encode()
            + b'","message_ids":[1]}'
        )
        resp = self.client.post(
            "/inbox/ack",
            content=raw,
            headers={"content-type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("duplicate", resp.json()["detail"].lower())

    def test_ice_rejects_duplicate_fields(self):
        auth = pq_client.relay_auth_payload(
            "pquserxx", self.pq, purpose="ice"
        )
        raw = (
            b'{"username":"pquserxx","username":"eviluser","timestamp":'
            + str(auth["timestamp"]).encode()
            + b',"nonce":"'
            + auth["nonce"].encode()
            + b'","signature":"'
            + auth["signature"].encode()
            + b'"}'
        )
        resp = self.client.post(
            "/ice",
            content=raw,
            headers={"content-type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("duplicate", resp.json()["detail"].lower())

    def test_xftp_create_rejects_duplicate_fields(self):
        auth = pq_client.relay_auth_payload(
            "pquserxx", self.pq, purpose="xftp-create"
        )
        raw = (
            b'{"username":"pquserxx","username":"eviluser","timestamp":'
            + str(auth["timestamp"]).encode()
            + b',"nonce":"'
            + auth["nonce"].encode()
            + b'","signature":"'
            + auth["signature"].encode()
            + b'","chunk_size":'
            + str(protocol.XFTP_CHUNK_SIZES[0]).encode()
            + b',"n_chunks":1}'
        )
        resp = self.client.post(
            "/xftp/create",
            content=raw,
            headers={"content-type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("duplicate", resp.json()["detail"].lower())

    def test_json_content_length_over_cap_rejected(self):
        import server as server_mod

        huge = server_mod.MAX_JSON_REQUEST_BYTES + 1
        resp = self.client.post(
            "/send",
            content=b"{}",
            headers={
                "content-type": "application/json",
                "content-length": str(huge),
            },
        )
        self.assertEqual(resp.status_code, 413)

    def test_ws_rejects_duplicate_auth_fields(self):
        auth = pq_client.relay_auth_payload(
            "pquserxx", self.pq, purpose="ws"
        )
        text = (
            '{"type":"auth","type":"evil","username":"pquserxx",'
            '"timestamp":%d,"nonce":"%s","signature":"%s"}'
            % (auth["timestamp"], auth["nonce"], auth["signature"])
        )
        outcome = {"done": False, "error": None}

        def _run():
            try:
                with self.client.websocket_connect("/ws") as ws:
                    ws.send_text(text)
                    try:
                        ws.receive_json()
                        outcome["error"] = "unexpected frame"
                    except Exception as exc:
                        outcome["error"] = type(exc).__name__
            except Exception as exc:
                outcome["error"] = type(exc).__name__
            finally:
                outcome["done"] = True

        thr = threading.Thread(target=_run)
        thr.start()
        thr.join(timeout=3)
        self.assertTrue(outcome["done"], "websocket hung after duplicate-key auth")
        self.assertNotEqual(outcome["error"], "unexpected frame")

    def test_inbox_purges_messages_past_ttl(self):
        mid = database.store_message(
            "pquserxx", "pquserxx", {"suite": "sealed-pq-v1", "pad": "stale"}
        )
        stale_ts = int(time.time()) - protocol.MESSAGE_MAX_AGE_SECONDS - 5
        with sqlite3.connect(database.DB_NAME) as conn:
            conn.execute(
                "UPDATE messages SET created_at=? WHERE id=?",
                (stale_ts, mid),
            )
            conn.commit()
        auth = pq_client.relay_auth_payload(
            "pquserxx", self.pq, purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200, inbox.text)
        ids = [m["id"] for m in inbox.json()["messages"]]
        self.assertNotIn(mid, ids)


if __name__ == "__main__":
    unittest.main()
