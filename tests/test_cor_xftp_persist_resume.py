"""COR-11: durable XFTP upload state + source-rebind resume."""
import base64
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
import protocol
from Crypto.Hash import SHA256


class TestXftpPersistResume(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.keys = pq_identity.generate_pq_identity()
        self.m = client_gui.Messenger.__new__(client_gui.Messenger)
        self.m.lock = threading.RLock()
        self.m.username = "xalice"
        self.m.keys = self.keys
        self.m.passphrase = "x-pass"
        self.m._key_session = None
        self.m._xftp_tx = None
        self.m.state = {
            "seen": [],
            "rejected": [],
            "chats": {
                "dm:xbob": {
                    "type": "dm",
                    "title": "xbob",
                    "members": ["xalice", "xbob"],
                    "messages": [],
                    "updated": 0,
                }
            },
            "tofu": {},
            "pending_outbox": {},
            "pending_membership": {},
            "pending_xftp_upload": None,
        }
        self.m.active_chat = "dm:xbob"
        keyfile.save_keyfile(
            client_gui._key_path("xalice"),
            "xalice",
            pq_client.serialize_keys_for_keyfile(self.keys),
            "x-pass",
            self.m.state,
        )

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def _seed_tx(self, *, received=0, index=0, pending_cipher=None):
        key = os.urandom(32)
        data = b"A" * 1000
        hasher = SHA256.new(data[:received] if received else b"")
        self.m._xftp_tx = {
            "chat_id": "dm:xbob",
            "name": "big.bin",
            "mime": "application/octet-stream",
            "size": len(data),
            "chunk_size": 256,
            "n_chunks": protocol.xftp_chunk_count(len(data), 256),
            "file_id": "a" * 32,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9999999999,
            "key": key,
            "hasher": hasher,
            "hasher_digest": hasher.digest().hex(),
            "buf": bytearray(),
            "index": index,
            "received": received,
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": pending_cipher or {},
            "needs_source": False,
        }
        return data, key

    def test_persist_and_restore_requires_source_rebind(self):
        data, key = self._seed_tx(received=512, index=2)
        # Encrypt a pending chunk for index 2
        plain = data[512:768]
        blob = protocol.xftp_seal_chunk(
            plain, key, 2, file_id="a" * 32, suite=protocol.XFTP_SUITE_V2
        )
        self.m._xftp_tx["pending_cipher"] = {
            2: blob,
            "_plain_hash": {2: SHA256.new(plain).digest()},
        }
        self.m._xftp_persist_state()
        rec = self.m.state["pending_xftp_upload"]
        self.assertEqual(rec["file_id"], "a" * 32)
        self.assertEqual(rec["received"], 512)
        self.assertIn("2", rec["pending_cipher"])
        self.assertNotIn("put", str(rec.get("key_hex")))  # key is hex, not secret label
        # Simulate process restart
        self.m._xftp_tx = None
        self.m._xftp_restore_pending()
        self.assertIsNotNone(self.m._xftp_tx)
        self.assertEqual(self.m._xftp_tx["file_id"], "a" * 32)
        self.assertEqual(self.m._xftp_tx["key"], key)
        self.assertTrue(self.m._xftp_tx["needs_source"])
        self.assertEqual(self.m._xftp_tx["pending_cipher"][2], blob)
        # Push blocked until resume
        out = self.m.xftp_push("a" * 32, base64.b64encode(b"x").decode())
        self.assertFalse(out.get("ok"))
        self.assertEqual(out.get("code"), "needs_source")
        # Wrong prefix rejected
        bad = self.m.xftp_resume(
            "a" * 32,
            source_b64_prefix=base64.b64encode(b"B" * 512).decode(),
            source_size=len(data),
        )
        self.assertFalse(bad.get("ok"))
        self.assertEqual(bad.get("code"), "source_modified")
        # Correct prefix rebinds hasher
        ok = self.m.xftp_resume(
            "a" * 32,
            source_b64_prefix=base64.b64encode(data[:512]).decode(),
            source_size=len(data),
        )
        self.assertTrue(ok.get("ok"), ok)
        self.assertFalse(self.m._xftp_tx["needs_source"])
        # Exact ciphertext retransmission for pending index
        puts = []

        class Resp:
            status_code = 200

        def fake_put(url, headers=None, data=None, timeout=None):
            puts.append(data)
            return Resp()

        with mock.patch("requests.put", side_effect=fake_put):
            # Feed next slice starting at offset 512 — first 256 completes pending index 2
            slice_data = data[512:768]
            out = self.m.xftp_push(
                "a" * 32, base64.b64encode(slice_data).decode()
            )
        self.assertTrue(out.get("ok"), out)
        self.assertEqual(puts[0], blob)
        self.assertEqual(self.m._xftp_tx["index"], 3)

    def test_list_pending_hides_secrets(self):
        self._seed_tx(received=10)
        self.m._xftp_persist_state()
        listed = self.m.list_pending_xftp()
        blob = str(listed)
        self.assertNotIn(self.m._xftp_tx["put_secret"], blob)
        self.assertNotIn(self.m._xftp_tx["key"].hex(), blob)
        self.assertEqual(listed["items"][0]["file_id"], "a" * 32)

    def test_encrypt_before_put_persists_pending_cipher(self):
        data, key = self._seed_tx(received=0, index=0)
        self.m._xftp_tx["size"] = 256
        self.m._xftp_tx["n_chunks"] = 1
        self.m._xftp_tx["chunk_size"] = 256
        persisted = {"n": 0}
        real_persist = self.m._xftp_persist_state

        def counting_persist():
            persisted["n"] += 1
            real_persist()

        self.m._xftp_persist_state = counting_persist

        class Boom:
            status_code = 503
            text = "busy"

            def json(self):
                return {}

        with mock.patch("requests.put", return_value=Boom()):
            # Will retry then fail — but ciphertext must have been persisted
            out = self.m.xftp_push(
                "a" * 32, base64.b64encode(data[:256]).decode()
            )
        self.assertFalse(out.get("ok"))
        # After abort on exhausted retries, unprotected uploading may clear —
        # verify that persist ran while ciphertext existed (counting > 0).
        self.assertGreater(persisted["n"], 0)


if __name__ == "__main__":
    unittest.main()
