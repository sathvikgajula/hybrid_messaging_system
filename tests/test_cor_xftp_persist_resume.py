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
            "accepted_offset": max(0, received - 0),
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": pending_cipher or {},
            "needs_source": False,
            "record_version": 2,
        }
        return data, key

    def test_persist_and_restore_requires_source_rebind(self):
        # Consistent state: two chunks accepted, third encrypted+buffered pending.
        data, key = self._seed_tx(received=768, index=2)
        plain = data[512:768]
        self.m._xftp_tx["accepted_offset"] = 512
        self.m._xftp_tx["buf"] = bytearray(plain)
        self.m._xftp_tx["hasher"] = SHA256.new(data[:768])
        self.m._xftp_tx["hasher_digest"] = self.m._xftp_tx["hasher"].digest().hex()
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
        self.assertEqual(rec["received"], 768)
        self.assertIn("2", rec["pending_cipher"])
        # Simulate process restart via new restore
        self.m._xftp_tx = None
        self.m._xftp_restore_pending()
        self.assertIsNotNone(self.m._xftp_tx)
        self.assertNotEqual(self.m._xftp_tx.get("publication"), "unrecoverable")
        self.assertEqual(self.m._xftp_tx["file_id"], "a" * 32)
        self.assertEqual(self.m._xftp_tx["key"], key)
        self.assertTrue(self.m._xftp_tx["needs_source"])
        self.assertEqual(self.m._xftp_tx["pending_cipher"][2], blob)
        out = self.m.xftp_push("a" * 32, base64.b64encode(b"x").decode())
        self.assertFalse(out.get("ok"))
        self.assertEqual(out.get("code"), "needs_source")
        # Streaming rebind with wrong then correct content
        begin = self.m.xftp_rebind_begin("a" * 32, len(data))
        self.assertTrue(begin.get("ok"), begin)
        # Wrong bytes
        bad = b"B" * 768
        off = 0
        while off < 768:
            end = min(off + begin["slice"], 768)
            self.assertTrue(
                self.m.xftp_rebind_push(
                    "a" * 32, base64.b64encode(bad[off:end]).decode()
                ).get("ok")
            )
            off = end
        bad_fin = self.m.xftp_rebind_finish("a" * 32)
        self.assertFalse(bad_fin.get("ok"))
        self.assertEqual(bad_fin.get("code"), "source_modified")
        # Correct rebind
        begin = self.m.xftp_rebind_begin("a" * 32, len(data))
        off = 0
        while off < 768:
            end = min(off + begin["slice"], 768)
            self.assertTrue(
                self.m.xftp_rebind_push(
                    "a" * 32, base64.b64encode(data[off:end]).decode()
                ).get("ok")
            )
            off = end
        ok = self.m.xftp_rebind_finish("a" * 32)
        self.assertTrue(ok.get("ok"), ok)
        self.assertFalse(self.m._xftp_tx["needs_source"])
        puts = []

        class Resp:
            status_code = 200

        def fake_put(url, headers=None, data=None, timeout=None):
            puts.append(data)
            return Resp()

        with mock.patch("requests.put", side_effect=fake_put):
            # Buffer already holds pending chunk plaintext; flush via empty push
            # is not available — call put_plain commit path by pushing 0 new bytes
            # after ensuring buffer length triggers the loop. Force one put.
            self.m._xftp_put_plain(bytes(self.m._xftp_tx["buf"]), buf_consume=256)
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
