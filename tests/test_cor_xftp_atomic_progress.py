"""COR-11: atomic XFTP chunk progress, completed manifest, streaming rebind."""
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


def _messenger(tmp, username="xalice"):
    keys = pq_identity.generate_pq_identity()
    m = client_gui.Messenger.__new__(client_gui.Messenger)
    m.lock = threading.RLock()
    m.username = username
    m.keys = keys
    m.passphrase = "x-pass"
    m._key_session = None
    m._xftp_tx = None
    m.state = {
        "seen": [],
        "rejected": [],
        "chats": {
            "dm:xbob": {
                "type": "dm",
                "title": "xbob",
                "members": [username, "xbob"],
                "messages": [],
                "updated": 0,
            }
        },
        "tofu": {},
        "pending_outbox": {},
        "pending_membership": {},
        "pending_group_ops": {},
        "pending_xftp_upload": None,
    }
    m.active_chat = "dm:xbob"
    keyfile.save_keyfile(
        client_gui._key_path(username),
        username,
        pq_client.serialize_keys_for_keyfile(keys),
        "x-pass",
        m.state,
    )
    return m


class TestAtomicChunkProgress(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_crash_between_index_advance_and_buffer_drop_is_impossible(self):
        """Accepted progress persists index+buffer together (no split window)."""
        m = _messenger(self.tmp)
        chunk = 256
        data = b"A" * (chunk * 2)
        key = os.urandom(32)
        m._xftp_tx = {
            "chat_id": "dm:xbob",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": len(data),
            "chunk_size": chunk,
            "n_chunks": 2,
            "file_id": "a" * 32,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9,
            "key": key,
            "hasher": SHA256.new(data[:chunk]),
            "hasher_digest": SHA256.new(data[:chunk]).hexdigest(),
            "buf": bytearray(data[:chunk]),
            "index": 0,
            "received": chunk,
            "accepted_offset": 0,
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {},
            "needs_source": False,
            "record_version": 2,
        }
        persists = []

        def tracking_persist():
            rec = m._xftp_record_from_tx(m._xftp_tx)
            persists.append(
                {
                    "index": rec["index"],
                    "buf_len": len(base64.b64decode(rec["buf_b64"])),
                    "accepted": rec["accepted_offset"],
                    "pending": [
                        k for k in (rec.get("pending_cipher") or {}) if k != "_plain_hash"
                    ],
                }
            )
            # Real persist into keyfile.
            client_gui.Messenger._xftp_persist_state(m)

        class Ok:
            status_code = 200
            text = ""
            headers = {}

        with mock.patch.object(m, "_xftp_persist_state", side_effect=tracking_persist):
            with mock.patch("requests.put", return_value=Ok()):
                m._xftp_put_plain(data[:chunk], buf_consume=chunk)

        # Final durable record must never show advanced index with old buf head.
        for snap in persists:
            if snap["index"] > 0:
                self.assertEqual(snap["buf_len"], 0)
                self.assertEqual(snap["accepted"], chunk)
                self.assertEqual(snap["pending"], [])

        # Reload into a *new* client from encrypted keyfile.
        _u, keys, _e, state, _s = keyfile.load_keyfile(
            client_gui._key_path("xalice"), "x-pass"
        )
        m2 = _messenger(self.tmp, "xalice2")
        m2.username = "xalice"
        m2.keys = pq_client.deserialize_keys_from_keyfile(keys)
        m2.state = state
        m2._xftp_restore_pending()
        self.assertEqual(m2._xftp_tx["index"], 1)
        self.assertEqual(m2._xftp_tx["accepted_offset"], chunk)
        self.assertEqual(len(m2._xftp_tx["buf"]), 0)

    def test_completed_manifest_survives_empty_hasher_restore(self):
        m = _messenger(self.tmp)
        digest = SHA256.new(b"hello-file").hexdigest()
        m._xftp_tx = {
            "chat_id": "dm:xbob",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": 10,
            "chunk_size": 256,
            "n_chunks": 1,
            "file_id": "b" * 32,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9,
            "key": os.urandom(32),
            "hasher": SHA256.new(),  # empty — must not be used for offer
            "hasher_digest": digest,
            "buf": bytearray(),
            "index": 1,
            "received": 10,
            "accepted_offset": 10,
            "publication": "upload_complete",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {},
            "needs_source": False,
            "completed_manifest": {
                "sha256": digest,
                "size": 10,
                "chunk_size": 256,
                "n_chunks": 1,
                "file_id": "b" * 32,
                "name": "f.bin",
                "mime": "application/octet-stream",
                "suite": protocol.XFTP_SUITE_V2,
                "expires": 9,
            },
            "record_version": 2,
            "offer_id": "offer1",
        }
        m._xftp_persist_state()
        _u, keys, _e, state, _s = keyfile.load_keyfile(
            client_gui._key_path("xalice"), "x-pass"
        )
        m2 = client_gui.Messenger.__new__(client_gui.Messenger)
        m2.lock = threading.RLock()
        m2.username = "xalice"
        m2.keys = pq_client.deserialize_keys_from_keyfile(keys)
        m2.passphrase = "x-pass"
        m2._key_session = None
        m2.state = state
        m2._xftp_tx = None
        m2._xftp_restore_pending()
        self.assertFalse(m2._xftp_tx.get("needs_source"))
        self.assertEqual(m2._xftp_tx["completed_manifest"]["sha256"], digest)
        self.assertNotEqual(
            m2._xftp_tx["completed_manifest"]["sha256"], SHA256.new().hexdigest()
        )
        listed = m2.list_pending_xftp()
        self.assertEqual(listed["items"][0]["resume"], "publish")

    def test_streaming_rebind_rejects_modified_source(self):
        m = _messenger(self.tmp)
        data = b"C" * 1000
        digest = SHA256.new(data[:500]).hexdigest()
        m._xftp_tx = {
            "chat_id": "dm:xbob",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": len(data),
            "chunk_size": 256,
            "n_chunks": protocol.xftp_chunk_count(len(data), 256),
            "file_id": "c" * 32,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9,
            "key": os.urandom(32),
            "hasher": SHA256.new(),
            "hasher_digest": digest,
            "buf": bytearray(),
            "index": 1,
            "received": 500,
            "accepted_offset": 256,
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {},
            "needs_source": True,
            "record_version": 2,
        }
        begin = m.xftp_rebind_begin("c" * 32, len(data))
        self.assertTrue(begin.get("ok"), begin)
        slice_n = begin["slice"]
        # Feed wrong bytes
        bad = b"D" * 500
        off = 0
        while off < 500:
            end = min(off + slice_n, 500)
            step = m.xftp_rebind_push(
                "c" * 32, base64.b64encode(bad[off:end]).decode()
            )
            self.assertTrue(step.get("ok"), step)
            off = end
        fin = m.xftp_rebind_finish("c" * 32)
        self.assertFalse(fin.get("ok"))
        self.assertEqual(fin.get("code"), "source_modified")

    def test_streaming_rebind_success_unlocks_push(self):
        m = _messenger(self.tmp)
        data = b"E" * 600
        digest = SHA256.new(data[:400]).hexdigest()
        fid = "d" * 32
        m._xftp_tx = {
            "chat_id": "dm:xbob",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": len(data),
            "chunk_size": 256,
            "n_chunks": protocol.xftp_chunk_count(len(data), 256),
            "file_id": fid,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9,
            "key": os.urandom(32),
            "hasher": SHA256.new(),
            "hasher_digest": digest,
            "buf": bytearray(data[256:400]),
            "index": 1,
            "received": 400,
            "accepted_offset": 256,
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {},
            "needs_source": True,
            "record_version": 2,
        }
        begin = m.xftp_rebind_begin(fid, len(data))
        self.assertTrue(begin.get("ok"))
        off = 0
        while off < 400:
            end = min(off + begin["slice"], 400)
            self.assertTrue(
                m.xftp_rebind_push(fid, base64.b64encode(data[off:end]).decode()).get(
                    "ok"
                )
            )
            off = end
        fin = m.xftp_rebind_finish(fid)
        self.assertTrue(fin.get("ok"), fin)
        self.assertFalse(m._xftp_tx["needs_source"])
        blocked = m.xftp_push(fid, base64.b64encode(b"x").decode())
        # Still may fail size checks, but not needs_source
        self.assertNotEqual(blocked.get("code"), "needs_source")


class TestGroupChildOutboxAuth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.m = _messenger(self.tmp, "galice")
        self.m.state["chats"]["group:g1"] = {
            "type": "group",
            "group_id": "g1",
            "title": "G",
            "members": ["galice", "gbob"],
            "membership_epoch": 2,
            "creator": "galice",
            "messages": [],
            "updated": 0,
        }
        self.m.state["pending_group_ops"]["op1"] = {
            "op_id": "op1",
            "chat_id": "group:g1",
            "kind": "message",
            "epoch": 2,
            "packed": "x",
            "preview": "hi",
            "pending": ["gremoved"],
            "done": ["gbob"],
        }
        self.m.state["pending_outbox"]["gmsg:group:g1:op1:gremoved"] = {
            "recipient": "gremoved",
            "payload": {"suite": "sealed-pq-v1", "ciphertext": "c"},
            "status": "pending",
            "nbytes": 10,
            "chat_id": "group:g1",
            "kind": "message",
            "group_op_id": "op1",
            "epoch": 2,
        }

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_individual_outbox_retry_respects_membership(self):
        out = self.m.retry_pending_outbox("gmsg:group:g1:op1:gremoved")
        self.assertFalse(out.get("ok"))
        self.assertIn("eligible", (out.get("error") or "").lower())


class TestBlobKeyInspectFailClosed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.m = _messenger(self.tmp, "blobu")

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_listdir_failure_refuses_new_key(self):
        self.m.state.pop("blob_key", None)
        with mock.patch("os.listdir", side_effect=OSError("eacces")):
            # Directory appears to exist
            with mock.patch("os.path.isdir", return_value=True):
                with self.assertRaises(RuntimeError) as ctx:
                    self.m._blob_key()
        self.assertIn("inspect", str(ctx.exception).lower())
        self.assertNotIn("blob_key", self.m.state)


if __name__ == "__main__":
    unittest.main()
