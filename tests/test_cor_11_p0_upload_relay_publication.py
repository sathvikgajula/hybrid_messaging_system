"""COR-11 P0: persist-after-accept, restore validation, group pub, relay orphan, rebind."""
import base64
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
import protocol
import xftp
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
            },
            "group:g1": {
                "type": "group",
                "group_id": "g1",
                "title": "G",
                "members": [username, "xbob", "xcarol"],
                "membership_epoch": 3,
                "messages": [],
                "updated": 0,
            },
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


class TestPersistFailAfterRelayAccept(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_persist_fail_after_accept_keeps_pending_cipher_no_abort(self):
        m = _messenger(self.tmp)
        chunk = 256
        plain = b"P" * chunk
        key = os.urandom(32)
        fid = "a" * 32
        m._xftp_tx = {
            "chat_id": "dm:xbob",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": chunk * 2,
            "chunk_size": chunk,
            "n_chunks": 2,
            "file_id": fid,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9999999999,
            "key": key,
            "hasher": SHA256.new(),
            "hasher_digest": SHA256.new().hexdigest(),
            "buf": bytearray(plain),
            "index": 0,
            "received": chunk,
            "accepted_offset": 0,
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {},
            "needs_source": False,
            "record_version": 2,
        }
        real_persist = m._xftp_persist_state
        persist_calls = {"n": 0}

        def flaky_persist():
            persist_calls["n"] += 1
            # First call: pre-put ciphertext persist — succeed.
            # Second call: post-accept progress commit — fail.
            if persist_calls["n"] >= 2:
                raise OSError("disk full")
            return real_persist()

        ok_resp = mock.Mock(status_code=200, headers={}, text="ok")
        with mock.patch.object(m, "_xftp_persist_state", side_effect=flaky_persist):
            with mock.patch("client_gui.requests.put", return_value=ok_resp):
                with mock.patch.object(m, "_xftp_abort") as abort:
                    try:
                        m._xftp_put_plain(plain, buf_consume=chunk)
                        self.fail("expected _XftpPersistError")
                    except client_gui._XftpPersistError:
                        pass
                    abort.assert_not_called()
        tx = m._xftp_tx
        self.assertEqual(tx["index"], 0)
        self.assertEqual(tx["accepted_offset"], 0)
        self.assertIn(0, tx["pending_cipher"])
        self.assertEqual(len(tx["buf"]), chunk)
        blob = tx["pending_cipher"][0]
        self.assertTrue(isinstance(blob, (bytes, bytearray)) and len(blob) > 0)

        # xftp_push must not abort on persist_failed.
        m._xftp_tx["buf"] = bytearray()
        m._xftp_tx["pending_cipher"] = {}
        m._xftp_tx["hasher"] = SHA256.new()
        m._xftp_tx["received"] = 0
        m._xftp_tx["publication"] = "uploading"
        persist_calls["n"] = 0
        real_persist2 = client_gui.Messenger._xftp_persist_state.__get__(m, client_gui.Messenger)

        def flaky2():
            persist_calls["n"] += 1
            if persist_calls["n"] >= 2:
                raise OSError("disk full")
            return real_persist2()

        with mock.patch.object(m, "_xftp_persist_state", side_effect=flaky2):
            with mock.patch("client_gui.requests.put", return_value=ok_resp):
                with mock.patch.object(m, "_xftp_abort") as abort:
                    out = m.xftp_push(fid, base64.b64encode(plain).decode())
                    self.assertFalse(out["ok"])
                    self.assertEqual(out["code"], "persist_failed")
                    self.assertTrue(out.get("recoverable"))
                    abort.assert_not_called()
                    self.assertEqual(
                        m._xftp_tx.get("publication"),
                        "relay_accepted_commit_pending",
                    )


class TestRestoreValidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_pending_cipher_without_digest_map_unrecoverable(self):
        m = _messenger(self.tmp)
        key = os.urandom(32)
        blob = protocol.xftp_seal_chunk(
            b"\x00" * 256, key, 0, file_id="a" * 32
        )
        m.state["pending_xftp_upload"] = {
            "record_version": 2,
            "chat_id": "dm:xbob",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": 512,
            "chunk_size": 256,
            "n_chunks": 2,
            "file_id": "a" * 32,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9999999999,
            "key_hex": key.hex(),
            "hasher_digest": "ab" * 32,
            "buf_b64": base64.b64encode(b"\x00" * 256).decode(),
            "index": 0,
            "received": 256,
            "accepted_offset": 0,
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            # Ciphertext present but digest map entirely absent.
            "pending_cipher": {"0": base64.b64encode(blob).decode()},
            "needs_source": True,
            "completed_manifest": None,
        }
        m._xftp_restore_pending()
        self.assertEqual(m._xftp_tx["publication"], "unrecoverable")


class TestMissingParentAuth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_missing_parent_refuses_new_submission(self):
        m = _messenger(self.tmp)
        entry = {
            "recipient": "xbob",
            "chat_id": "group:g1",
            "group_op_id": "missing-op",
            "status": "pending",
            "epoch": 3,
        }
        ok, err = m._outbox_group_submit_allowed("k", entry, "xbob")
        self.assertFalse(ok)
        self.assertIn("missing parent", err)


class TestGroupPublicationPreserve(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_finish_again_preserves_done_recipients(self):
        m = _messenger(self.tmp)
        key = os.urandom(32)
        offer = {
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": 10,
            "chunk_size": 256,
            "n_chunks": 1,
            "sha256": SHA256.new(b"0123456789").hexdigest(),
            "file_id": "b" * 32,
            "get_secret": "get",
            "key": key.hex(),
            "expires": 9999999999,
            "xftp_suite": protocol.XFTP_SUITE_V2,
        }
        offer_id = "offerdeadbeef"
        packed = {"event": "xftp", "xftp": offer}
        m.state["pending_group_ops"][offer_id] = {
            "op_id": offer_id,
            "chat_id": "group:g1",
            "kind": "xftp",
            "epoch": 3,
            "packed": packed,
            "preview": "📦 f.bin",
            "pending": ["xcarol"],
            "done": ["xbob"],
            "file_id": offer["file_id"],
            "xftp": dict(offer),
            "status": "partial",
        }
        m._xftp_tx = {
            "chat_id": "group:g1",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": 10,
            "chunk_size": 256,
            "n_chunks": 1,
            "file_id": offer["file_id"],
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9999999999,
            "key": key,
            "hasher": None,
            "hasher_digest": offer["sha256"],
            "buf": bytearray(),
            "index": 1,
            "received": 10,
            "accepted_offset": 10,
            "publication": "offer_partial",
            "offer_id": offer_id,
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {},
            "completed_manifest": {
                "sha256": offer["sha256"],
                "size": 10,
                "chunk_size": 256,
                "n_chunks": 1,
                "file_id": offer["file_id"],
                "name": "f.bin",
                "mime": "application/octet-stream",
                "suite": protocol.XFTP_SUITE_V2,
                "expires": 9999999999,
            },
            "needs_source": False,
            "record_version": 2,
        }

        def fake_send(member, packed_arg, suite, op_key=None, outbox_meta=None):
            # Membership changed — new member should NOT appear in fan-out.
            self.assertEqual(member, "xcarol")
            self.assertNotIn("xdave", (m.state["chats"]["group:g1"]["members"]))
            return {"ok": False, "error": "network", "code": "transport"}

        # Mutate membership — must not rebuild recipient lists from it.
        m.state["chats"]["group:g1"]["members"] = ["xalice", "xbob", "xcarol", "xdave"]
        m.state["chats"]["group:g1"]["membership_epoch"] = 99
        with mock.patch.object(m, "_send_envelope", side_effect=fake_send):
            with mock.patch.object(m, "_xftp_persist_state"):
                with mock.patch.object(m, "_persist"):
                    out = m.xftp_finish(offer["file_id"])
        self.assertFalse(out["ok"])
        op = m.state["pending_group_ops"][offer_id]
        self.assertEqual(op["done"], ["xbob"])
        self.assertEqual(op["pending"], ["xcarol"])
        self.assertEqual(op["epoch"], 3)


class TestRelayOrphanCiphertext(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = self.tmp

    def tearDown(self):
        for root, dirs, files in os.walk(self.tmp, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        os.rmdir(self.tmp)

    def test_orphan_file_ready_false_rejects_divergent_repairs_identical(self):
        info = xftp.create(protocol.XFTP_CHUNK_SIZES[0], 1, owner="alice")
        key = os.urandom(32)
        plain = os.urandom(protocol.XFTP_CHUNK_SIZES[0])
        blob = protocol.xftp_seal_chunk(plain, key, 0, file_id=info["file_id"])
        # Simulate crash: chunk file present, readiness still false.
        path = xftp._chunk_path(info["file_id"], 0)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(blob)
        meta = xftp._load_meta(info["file_id"])
        meta["ready"][0] = False
        xftp._save_meta(info["file_id"], meta)

        other = protocol.xftp_seal_chunk(
            os.urandom(protocol.XFTP_CHUNK_SIZES[0]),
            key,
            0,
            file_id=info["file_id"],
        )
        with self.assertRaises(ValueError):
            xftp.put_chunk(info["file_id"], 0, info["put_secret"], other)

        again = xftp.put_chunk(info["file_id"], 0, info["put_secret"], blob)
        self.assertTrue(again.get("resumed"))
        meta2 = xftp._load_meta(info["file_id"])
        self.assertTrue(meta2["ready"][0])


class TestPushCommitPendingContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_push_does_not_consume_slice_while_commit_pending(self):
        m = _messenger(self.tmp)
        chunk = 256
        plain = b"Q" * chunk
        key = os.urandom(32)
        fid = "e" * 32
        m._xftp_tx = {
            "chat_id": "dm:xbob",
            "name": "f.bin",
            "mime": "application/octet-stream",
            "size": chunk * 4,
            "chunk_size": chunk,
            "n_chunks": 4,
            "file_id": fid,
            "put_secret": "put",
            "get_secret": "get",
            "expires": 9999999999,
            "key": key,
            "hasher": SHA256.new(plain),
            "hasher_digest": SHA256.new(plain).hexdigest(),
            "buf": bytearray(plain),
            "index": 0,
            "received": chunk,
            "accepted_offset": 0,
            "publication": "relay_accepted_commit_pending",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {
                0: protocol.xftp_seal_chunk(
                    plain, key, 0, file_id=fid, suite=protocol.XFTP_SUITE_V2
                ),
                "_plain_hash": {0: SHA256.new(plain).digest()},
            },
            "needs_source": False,
            "record_version": 2,
        }
        # New source slice must not be ingested while commit is pending.
        out = m.xftp_push(fid, base64.b64encode(b"Z" * chunk).decode())
        self.assertFalse(out["ok"])
        self.assertEqual(out["code"], "commit_pending")
        self.assertEqual(out.get("consumed"), 0)
        self.assertEqual(m._xftp_tx["received"], chunk)
        self.assertEqual(bytes(m._xftp_tx["buf"]), plain)
        # Explicit reconcile API exists and does not claim source consumption.
        with mock.patch("client_gui.requests.put") as put:
            put.return_value = mock.Mock(status_code=200, headers={}, text="ok")
            with mock.patch.object(m, "_xftp_persist_state"):
                rec = m.xftp_reconcile_commit(fid)
        self.assertTrue(rec.get("ok"), rec)
        self.assertEqual(rec.get("consumed"), 0)
        self.assertTrue(rec.get("reconciled"))


class TestRebindBoundsAndDigest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def test_rebind_rejects_oversized_b64_before_decode(self):
        m = _messenger(self.tmp)
        m._xftp_tx = {
            "file_id": "c" * 32,
            "needs_source": True,
            "hasher_digest": "ab" * 32,
            "received": 1000,
            "accepted_offset": 0,
            "size": 2000,
            "_rebind": {"offset": 0, "target": 1000, "hasher": SHA256.new()},
        }
        huge = "A" * (((protocol.XFTP_PUSH_SLICE * 2 + 2) // 3) * 4 + 100)
        out = m.xftp_rebind_push("c" * 32, huge)
        self.assertFalse(out["ok"])
        self.assertEqual(out["code"], "slice_too_large")

    def test_rebind_finish_requires_expected_digest(self):
        m = _messenger(self.tmp)
        data = b"hello-prefix"
        m._xftp_tx = {
            "file_id": "d" * 32,
            "needs_source": True,
            "hasher_digest": None,
            "received": len(data),
            "accepted_offset": 0,
            "size": 100,
            "_rebind": {
                "offset": len(data),
                "target": len(data),
                "hasher": SHA256.new(data),
            },
        }
        out = m.xftp_rebind_finish("d" * 32)
        self.assertFalse(out["ok"])
        self.assertEqual(out["code"], "missing_source_digest")


class TestEducationalNoSideEffectOnReject(unittest.TestCase):
    def test_rejected_bind_does_not_create_marker(self):
        import server

        tmp = tempfile.mkdtemp()
        edu = os.path.join(tmp, "edu")
        env = {
            k: os.environ.get(k)
            for k in (
                "SEALED_EDUCATIONAL_RELAY",
                "SEALED_EDU_ROOT",
                "SEALED_DB",
                "SEALED_XFTP_DIR",
                "SEALED_BIND",
                "SEALED_ALLOW_CLASSICAL_MESSAGING",
                "SEALED_ALLOW_CLASSICAL_REGISTER",
            )
        }
        try:
            for k in env:
                os.environ.pop(k, None)
            os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
            os.environ["SEALED_EDU_ROOT"] = edu
            os.environ["SEALED_BIND"] = "0.0.0.0"
            with mock.patch.object(
                server,
                "_default_prod_db",
                return_value=os.path.join(tmp, "prod.db"),
            ):
                with mock.patch.object(
                    server,
                    "_default_prod_xftp",
                    return_value=os.path.join(tmp, "prod-xftp"),
                ):
                    with self.assertRaises(SystemExit):
                        server.assert_safe_bind()
            self.assertFalse(
                os.path.exists(os.path.join(edu, ".sealed-educational")),
                "rejected startup must not create educational marker",
            )
        finally:
            for k, v in env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
