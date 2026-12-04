"""Outgoing pending_outbox: durable-before-transmit and bounded admission."""
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import client_gui
import keyfile
import pq_client
import pq_identity


class TestOutboxDurability(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.alice = pq_identity.generate_pq_identity()
        self.bob = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("bobout", self.bob)
        fp = pq_identity.public_fingerprint(pubs)
        self.m = client_gui.Messenger.__new__(client_gui.Messenger)
        self.m.lock = threading.RLock()
        self.m.username = "aliceout"
        self.m.keys = self.alice
        self.m.passphrase = "out-pass"
        self.m._key_session = None
        self.m.state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {
                "bobout": {
                    "fingerprint": fp,
                    "public_keys": pubs,
                    "confirmed": True,
                }
            },
            "pending_outbox": {},
            "pending_membership": {},
        }
        self.m.lookup = lambda username, trust_if_new=True: {
            "ok": True,
            "username": "bobout",
            "public_keys": pubs,
            "fingerprint": fp,
        }
        keyfile.save_keyfile(
            client_gui._key_path("aliceout"),
            "aliceout",
            pq_client.serialize_keys_for_keyfile(self.alice),
            "out-pass",
            self.m.state,
        )

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_admit_rejects_at_capacity_without_eviction(self):
        box = self.m.state["pending_outbox"]
        for i in range(client_gui.MAX_PENDING_OUTBOX):
            self.assertTrue(
                self.m._remember_outbox(f"op:{i}", "bobout", {"suite": "x", "n": i})
            )
        first_payload = box["op:0"]["payload"]
        self.assertFalse(
            self.m._remember_outbox("op:new", "bobout", {"suite": "x", "n": 99})
        )
        self.assertEqual(len(box), client_gui.MAX_PENDING_OUTBOX)
        self.assertEqual(box["op:0"]["payload"], first_payload)
        # Updating an existing key remains allowed.
        self.assertTrue(
            self.m._remember_outbox("op:0", "bobout", {"suite": "x", "n": "retry"})
        )

    def test_persist_failure_blocks_network_submit(self):
        sealed_calls = {"n": 0}
        post_calls = {"n": 0}

        def boom_persist():
            raise OSError("disk full")

        real_seal = pq_client.seal_message

        def counting_seal(*a, **k):
            sealed_calls["n"] += 1
            return real_seal(*a, **k)

        with mock.patch.object(self.m, "_persist", side_effect=boom_persist):
            with mock.patch("pq_client.seal_message", side_effect=counting_seal):
                with mock.patch("requests.post") as post:
                    post.side_effect = lambda *a, **k: (_ for _ in ()).throw(
                        AssertionError("network must not run after persist fail")
                    )
                    out = self.m._send_envelope(
                        "bobout",
                        "hi",
                        op_key="dm:chat:abc",
                    )
        self.assertFalse(out.get("ok"))
        self.assertEqual(out.get("code"), "persist_failed")
        self.assertEqual(sealed_calls["n"], 1)
        self.assertNotIn("dm:chat:abc", self.m.state.get("pending_outbox") or {})
        self.assertEqual(post_calls["n"], 0)

    def test_list_pending_hides_ciphertext(self):
        payload = {"suite": "sealed-pq-v1", "ciphertext": "SECRET"}
        self.assertTrue(self.m._remember_outbox("dm:x:1", "bobout", payload))
        listed = self.m.list_pending_outbox()
        self.assertEqual(listed["count"], 1)
        self.assertNotIn("SECRET", json.dumps(listed))
        self.assertNotIn("payload", listed["items"][0])

    def test_retry_reuses_same_op_key_sealed(self):
        sealed = {"suite": "sealed-pq-v1", "msg_nonce": "n1", "v": 1}
        self.assertTrue(self.m._remember_outbox("dm:chat:op1", "bobout", sealed))
        seen = {}

        def fake_send(to_user, plaintext, scheme=None, *, op_key=None, sealed=None):
            seen["op_key"] = op_key
            seen["sealed"] = sealed
            return {"ok": True, "nonce": "n1"}

        with mock.patch.object(self.m, "_send_envelope", side_effect=fake_send):
            out = self.m.retry_pending_outbox("dm:chat:op1")
        self.assertTrue(out.get("ok"))
        self.assertEqual(seen["op_key"], "dm:chat:op1")
        self.assertEqual(seen["sealed"], sealed)


if __name__ == "__main__":
    unittest.main()
