"""Lightweight COR-04/10 recovery hooks for Workstream C+F.

Uses keyfile + in-process TestClient only — does not rewrite client_gui/server
ownership surfaces claimed by COR-11 / foundations / COR-05.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import keyfile
import pq_auth
import pq_client
import pq_envelope
import pq_identity
import protocol


class TestCor16RecoveryHooks(unittest.TestCase):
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
        cls.carol = pq_identity.generate_pq_identity()
        for name, ident in (
            ("recvalice", cls.alice),
            ("recvbob", cls.bob),
            ("recvcarol", cls.carol),
        ):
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
        try:
            os.unlink(cls.tmp.name)
        except OSError:
            pass

    def test_cor04_ack_after_keyfile_roundtrip(self):
        ak = pq_identity.keys_for_envelope(self.alice)
        bk = pq_identity.keys_for_envelope(self.bob)
        env = pq_envelope.seal(
            b"hook-durable",
            sender="recvalice",
            recipient="recvbob",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        send = self.client.post(
            "/send",
            json={"sender": "recvalice", "recipient": "recvbob", "payload": env},
        )
        self.assertEqual(send.status_code, 200, send.text)

        path = tempfile.NamedTemporaryFile(suffix=".key", delete=False).name
        try:
            state = {
                "seen": [],
                "rejected": [],
                "chats": {},
                "tofu": {},
                "pending_outbox": {},
                "pending_membership": {},
            }
            keyfile.save_keyfile(
                path,
                "recvbob",
                pq_client.serialize_keys_for_keyfile(self.bob),
                "recv-pass",
                state,
            )
            user, keys, _enc, loaded_state, _session = keyfile.load_keyfile(
                path, "recv-pass"
            )
            self.assertEqual(user, "recvbob")
            self.assertIsInstance(loaded_state, dict)
        finally:
            os.unlink(path)

        auth = pq_auth.auth_payload(
            "recvbob", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200)
        msgs = inbox.json()["messages"]
        self.assertTrue(msgs)
        mid = msgs[0]["id"]
        pt, ok, reason = pq_envelope.open_envelope(
            msgs[0]["payload"],
            expected_recipient="recvbob",
            recipient_kem_secret_seed=bk["kem_secret_seed"],
            sender_sig_public=ak["sig_public"],
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, b"hook-durable")
        ack = pq_auth.auth_payload(
            "recvbob",
            self.bob["sig"]["secret_seed"],
            purpose="inbox-ack",
            params={"message_ids": [mid]},
        )
        acked = self.client.post("/inbox/ack", json=ack)
        self.assertEqual(acked.status_code, 200)
        self.assertEqual(acked.json()["deleted"], 1)

    def test_cor04_outbox_replay_after_persist(self):
        ak = pq_identity.keys_for_envelope(self.alice)
        bk = pq_identity.keys_for_envelope(self.bob)
        sealed = pq_envelope.seal(
            b"outbox-hook",
            sender="recvalice",
            recipient="recvbob",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": {
                "dm:recv:1": {"to": "recvbob", "payload": sealed, "ts": time.time()}
            },
            "pending_membership": {},
        }
        path = tempfile.NamedTemporaryFile(suffix=".key", delete=False).name
        try:
            keyfile.save_keyfile(
                path,
                "recvalice",
                pq_client.serialize_keys_for_keyfile(self.alice),
                "recv-pass",
                state,
            )
            _user, _keys, _enc, loaded, _sess = keyfile.load_keyfile(path, "recv-pass")
            entry = loaded["pending_outbox"]["dm:recv:1"]
        finally:
            os.unlink(path)

        send = self.client.post(
            "/send",
            json={
                "sender": "recvalice",
                "recipient": entry["to"],
                "payload": entry["payload"],
            },
        )
        self.assertEqual(send.status_code, 200, send.text)
        auth = pq_auth.auth_payload(
            "recvbob", self.bob["sig"]["secret_seed"], purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200)
        found = False
        for m in inbox.json()["messages"]:
            pt, ok, _ = pq_envelope.open_envelope(
                m["payload"],
                expected_recipient="recvbob",
                recipient_kem_secret_seed=bk["kem_secret_seed"],
                sender_sig_public=ak["sig_public"],
            )
            if ok and pt == b"outbox-hook":
                found = True
                ack = pq_auth.auth_payload(
                    "recvbob",
                    self.bob["sig"]["secret_seed"],
                    purpose="inbox-ack",
                    params={"message_ids": [m["id"]]},
                )
                self.client.post("/inbox/ack", json=ack)
                break
        self.assertTrue(found)

    def test_cor10_group_outbox_fanout_replay(self):
        ak = pq_identity.keys_for_envelope(self.alice)
        bk = pq_identity.keys_for_envelope(self.bob)
        ck = pq_identity.keys_for_envelope(self.carol)
        gid = protocol.new_group_id()
        packed = protocol.pack_group(
            gid,
            "recv-g",
            ["recvalice", "recvbob", "recvcarol"],
            "group-hook",
            event="message",
            membership_epoch=1,
        )
        packed_b = packed.encode() if isinstance(packed, str) else packed
        box = {}
        for name, kem in (("recvbob", bk["kem_public"]), ("recvcarol", ck["kem_public"])):
            box[f"gmsg:{gid}:{name}"] = {
                "to": name,
                "payload": pq_envelope.seal(
                    packed_b,
                    sender="recvalice",
                    recipient=name,
                    recipient_kem_public=kem,
                    sender_sig_secret_seed=ak["sig_secret_seed"],
                ),
                "ts": time.time(),
            }
        state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": box,
            "pending_membership": {},
        }
        path = tempfile.NamedTemporaryFile(suffix=".key", delete=False).name
        try:
            keyfile.save_keyfile(
                path,
                "recvalice",
                pq_client.serialize_keys_for_keyfile(self.alice),
                "recv-pass",
                state,
            )
            _u, _k, _enc, loaded, _s = keyfile.load_keyfile(path, "recv-pass")
            replay = loaded["pending_outbox"]
        finally:
            os.unlink(path)

        self.assertEqual(len(replay), 2)
        for entry in replay.values():
            r = self.client.post(
                "/send",
                json={
                    "sender": "recvalice",
                    "recipient": entry["to"],
                    "payload": entry["payload"],
                },
            )
            self.assertEqual(r.status_code, 200, r.text)


if __name__ == "__main__":
    unittest.main()
