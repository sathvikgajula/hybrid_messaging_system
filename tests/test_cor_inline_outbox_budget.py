"""Inline attachment size vs durable outbox sealed-byte budget."""
import base64
import os
import queue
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
import protocol


class TestInlineOutboxBudget(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.alice = pq_identity.generate_pq_identity()
        self.bob = pq_identity.generate_pq_identity()
        pubs = pq_identity.sign_identity_bundle("bobcap", self.bob)
        fp = pq_identity.public_fingerprint(pubs)
        self.m = client_gui.Messenger.__new__(client_gui.Messenger)
        self.m.lock = threading.RLock()
        self.m.username = "alicecap"
        self.m.keys = self.alice
        self.m.passphrase = "cap-pass"
        self.m._key_session = None
        self.m.active_chat = "dm:bobcap"
        self.m.online = False
        self.m.events = queue.Queue()
        self.m.ice_servers = []
        self.m.call = None
        self.m._call_snapshot = lambda: None
        self.m.state = {
            "seen": [],
            "rejected": [],
            "chats": {
                "dm:bobcap": {
                    "type": "dm",
                    "title": "bobcap",
                    "members": ["alicecap", "bobcap"],
                    "fingerprint": fp,
                    "messages": [],
                    "updated": 0,
                }
            },
            "tofu": {
                "bobcap": {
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
            "username": "bobcap",
            "public_keys": pubs,
            "fingerprint": fp,
        }
        keyfile.save_keyfile(
            client_gui._key_path("alicecap"),
            "alicecap",
            pq_client.serialize_keys_for_keyfile(self.alice),
            "cap-pass",
            self.m.state,
        )

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_effective_inline_below_protocol_max(self):
        self.assertLess(
            client_gui.MAX_INLINE_DURABLE_FILE_BYTES, protocol.MAX_FILE_BYTES
        )
        self.assertEqual(client_gui.MAX_INLINE_DURABLE_FILE_BYTES, 4 * 1024 * 1024)

    def test_estimate_keeps_empty_outbox_under_budget(self):
        est = client_gui.estimate_inline_file_outbox_bytes(
            client_gui.MAX_INLINE_DURABLE_FILE_BYTES
        )
        self.assertLessEqual(est, client_gui.MAX_PENDING_OUTBOX_BYTES)

    def test_snapshot_exposes_inline_threshold(self):
        snap = self.m.snapshot()
        self.assertEqual(
            snap["max_inline_file_bytes"], client_gui.MAX_INLINE_DURABLE_FILE_BYTES
        )
        self.assertEqual(
            snap["max_file_bytes"], client_gui.MAX_INLINE_DURABLE_FILE_BYTES
        )
        self.assertEqual(snap["max_protocol_file_bytes"], protocol.MAX_FILE_BYTES)

    def test_send_file_routes_oversize_to_xftp_code(self):
        # Just above durable inline cap, still under historical MAX_FILE_BYTES.
        size = client_gui.MAX_INLINE_DURABLE_FILE_BYTES + 1
        data = b"x" * size
        b64 = base64.b64encode(data).decode()
        out = self.m.send_file("big.bin", b64, "application/octet-stream")
        self.assertFalse(out.get("ok"))
        self.assertEqual(out.get("code"), "use_xftp")
        self.assertEqual(out.get("max_inline"), client_gui.MAX_INLINE_DURABLE_FILE_BYTES)

    def test_small_file_admits_and_finalizes_with_mock_relay(self):
        data = b"hello-small"
        b64 = base64.b64encode(data).decode()

        class FakeResp:
            status_code = 200

            def json(self):
                return {"id": 42}

        with mock.patch("requests.post", return_value=FakeResp()):
            out = self.m.send_file("tiny.bin", b64, "application/octet-stream")
        self.assertTrue(out.get("ok"), out)
        self.assertEqual(len(self.m.state.get("pending_outbox") or {}), 0)
        msgs = self.m.state["chats"]["dm:bobcap"]["messages"]
        self.assertTrue(msgs)
        self.assertIn("tiny.bin", msgs[-1].get("text") or msgs[-1].get("body") or "")
        # Blob recoverable with stable key
        sha = out["sha256"]
        self.assertEqual(self.m._load_blob(sha), data)

    def test_partially_full_outbox_forces_xftp_when_estimate_exceeds_room(self):
        # Fill outbox near capacity with a large sealed stub.
        filler = {"suite": "sealed-pq-v1", "ciphertext": "Z" * (14 * 1024 * 1024)}
        self.assertTrue(self.m._remember_outbox("dm:fill:1", "bobcap", filler))
        # 2 MiB file estimate ~3.5 MiB — should not fit remaining ~2 MiB.
        size = 2 * 1024 * 1024
        data = b"y" * size
        b64 = base64.b64encode(data).decode()
        out = self.m.send_file("mid.bin", b64, "application/octet-stream")
        self.assertFalse(out.get("ok"))
        self.assertIn(out.get("code"), ("use_xftp", "outbox_full"))

    def test_boundary_just_at_inline_cap_with_empty_outbox(self):
        size = client_gui.MAX_INLINE_DURABLE_FILE_BYTES
        data = b"z" * size
        b64 = base64.b64encode(data).decode()

        class FakeResp:
            status_code = 200

            def json(self):
                return {"id": 7}

        with mock.patch("requests.post", return_value=FakeResp()):
            out = self.m.send_file("exact.bin", b64, "application/octet-stream")
        self.assertTrue(out.get("ok"), out)


class TestGroupMembershipRevalidate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.keys = pq_identity.generate_pq_identity()
        self.m = client_gui.Messenger.__new__(client_gui.Messenger)
        self.m.lock = threading.RLock()
        self.m.username = "galice"
        self.m.keys = self.keys
        self.m.passphrase = "g-pass"
        self.m._key_session = None
        self.m.state = {
            "seen": [],
            "rejected": [],
            "chats": {
                "group:g1": {
                    "type": "group",
                    "group_id": "g1",
                    "title": "Test",
                    "members": ["galice", "gbob", "gcarol"],
                    "membership_epoch": 2,
                    "creator": "galice",
                    "messages": [],
                    "updated": 0,
                }
            },
            "tofu": {},
            "pending_outbox": {},
            "pending_membership": {},
            "pending_group_ops": {
                "op1": {
                    "op_id": "op1",
                    "chat_id": "group:g1",
                    "kind": "message",
                    "epoch": 1,  # stale
                    "packed": "x",
                    "preview": "hi",
                    "pending": ["gbob"],
                    "done": [],
                }
            },
        }
        keyfile.save_keyfile(
            client_gui._key_path("galice"),
            "galice",
            pq_client.serialize_keys_for_keyfile(self.keys),
            "g-pass",
            self.m.state,
        )

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_retry_refuses_stale_epoch(self):
        out = self.m.retry_pending_group_ops("op1")
        self.assertFalse(out.get("ok"))
        self.assertIn("epoch", (out.get("error") or "").lower())
        self.assertEqual(
            self.m.state["pending_group_ops"]["op1"]["status"], "stale_membership"
        )

    def test_retry_skips_removed_member(self):
        op = self.m.state["pending_group_ops"]["op1"]
        op["epoch"] = 2
        op["pending"] = ["gbob", "gremoved"]
        self.m.state["chats"]["group:g1"]["members"] = ["galice", "gbob", "gcarol"]
        ok, err, eligible = self.m._revalidate_group_op(
            op, self.m.state["chats"]["group:g1"]
        )
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(eligible, ["gbob"])
        self.assertIn("gremoved", op.get("skipped_removed") or [])


class TestXftpOfferLifetime(unittest.TestCase):
    def test_abort_does_not_delete_when_offer_pending(self):
        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m._xftp_tx = {
            "file_id": "fid",
            "put_secret": "secret",
            "publication": "offer_pending",
        }
        deleted = {"n": 0}

        def fake_delete(*a, **k):
            deleted["n"] += 1
            raise AssertionError("must not delete")

        with mock.patch("requests.delete", side_effect=fake_delete):
            m._xftp_abort(delete_remote=True, clear_local=False)
        self.assertEqual(deleted["n"], 0)
        self.assertIsNotNone(m._xftp_tx)

    def test_begin_blocks_when_prior_offer_pending(self):
        tmp = tempfile.mkdtemp()
        old = client_gui.DATA_DIR
        client_gui.DATA_DIR = tmp
        try:
            m = client_gui.Messenger.__new__(client_gui.Messenger)
            m.lock = threading.RLock()
            m.username = "xalice"
            m.keys = pq_identity.generate_pq_identity()
            m.passphrase = "x"
            m._key_session = None
            m.active_chat = "dm:xbob"
            m.state = {
                "chats": {
                    "dm:xbob": {
                        "type": "dm",
                        "members": ["xalice", "xbob"],
                        "messages": [],
                    }
                }
            }
            m._xftp_tx = {
                "file_id": "oldfid",
                "publication": "offer_ambiguous",
                "put_secret": "s",
            }
            out = m.xftp_begin("f.bin", 100)
            self.assertFalse(out.get("ok"))
            self.assertEqual(out.get("code"), "xftp_offer_pending")
            self.assertEqual(m._xftp_tx["file_id"], "oldfid")
        finally:
            client_gui.DATA_DIR = old


if __name__ == "__main__":
    unittest.main()
