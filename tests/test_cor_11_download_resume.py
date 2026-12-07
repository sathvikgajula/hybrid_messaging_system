"""COR-11: persistent XFTP download restart-resume."""
import errno
import os
from pathlib import Path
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
from Crypto.Random import get_random_bytes


class TestXftpDownloadResume(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old_data = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        os.environ["SEALED_XFTP_DIR"] = os.path.join(self.tmp, "xftp")
        os.makedirs(os.environ["SEALED_XFTP_DIR"], exist_ok=True)
        self.keys = pq_identity.generate_pq_identity()
        self.m = client_gui.Messenger.__new__(client_gui.Messenger)
        self.m.lock = threading.RLock()
        self.m.username = "dlalice"
        self.m.keys = self.keys
        self.m.passphrase = "dl-pass"
        self.m._key_session = None
        self.m._xftp_tx = None
        self.dest_dir = os.path.join(self.tmp, "dest")
        os.makedirs(self.dest_dir, exist_ok=True)
        self.m.state = {
            "seen": [],
            "rejected": [],
            "chats": {
                "dm:dlbob": {
                    "type": "dm",
                    "title": "dlbob",
                    "members": ["dlalice", "dlbob"],
                    "messages": [],
                    "updated": 0,
                }
            },
            "tofu": {},
            "pending_outbox": {},
            "pending_membership": {},
            "pending_group_ops": {},
            "pending_xftp_upload": None,
            "pending_xftp_downloads": {},
        }
        keyfile.save_keyfile(
            client_gui._key_path("dlalice"),
            "dlalice",
            pq_client.serialize_keys_for_keyfile(self.keys),
            "dl-pass",
            self.m.state,
        )

    def tearDown(self):
        client_gui.DATA_DIR = self._old_data

    def _seed_offer(self, payload: bytes):
        chunk = protocol.XFTP_CHUNK_SIZES[0]
        n_chunks = protocol.xftp_chunk_count(len(payload), chunk)
        info = xftp.create(chunk, n_chunks, owner="dlbob")
        key = get_random_bytes(32)
        blobs = []
        for i in range(n_chunks):
            start = i * chunk
            block = payload[start : start + chunk]
            if len(block) < chunk:
                block = block + (b"\x00" * (chunk - len(block)))
            blob = protocol.xftp_seal_chunk(
                block, key, i, file_id=info["file_id"], suite=protocol.XFTP_SUITE_V2
            )
            xftp.put_chunk(info["file_id"], i, info["put_secret"], blob)
            blobs.append(blob)
        offer = {
            "name": "resume.bin",
            "mime": "application/octet-stream",
            "size": len(payload),
            "chunk_size": chunk,
            "n_chunks": n_chunks,
            "sha256": SHA256.new(payload).hexdigest(),
            "file_id": info["file_id"],
            "get_secret": info["get_secret"],
            "key": key.hex(),
            "expires": info["expires"],
            "xftp_suite": protocol.XFTP_SUITE_V2,
        }
        self.m.state["chats"]["dm:dlbob"]["messages"].append(
            {"from": "dlbob", "text": "file", "xftp": offer}
        )
        return offer, blobs

    def test_publication_never_replaces_an_existing_destination(self):
        source = Path(self.tmp) / "complete.partial"
        dest = Path(self.dest_dir) / "out.bin"
        source.write_bytes(b"download")
        dest.write_bytes(b"existing")
        digest = SHA256.new(b"download").hexdigest()
        move = client_gui._move_no_clobber
        def cross_volume(src, dst):
            if src == source:
                raise OSError(errno.EXDEV, "different volume")
            return move(src, dst)
        for mover in (move, cross_volume):
            with mock.patch.object(client_gui, "_move_no_clobber", side_effect=mover):
                with self.assertRaises(FileExistsError):
                    self.m._xftp_dl_publish_destination(source, dest, 8, digest)
                self.assertEqual(dest.read_bytes(), b"existing")
                self.assertEqual(source.read_bytes(), b"download")
        dest.unlink()
        with mock.patch.object(client_gui, "_move_no_clobber", side_effect=cross_volume):
            self.m._xftp_dl_publish_destination(source, dest, 8, digest)
        self.assertEqual(dest.read_bytes(), b"download")
        self.assertFalse(source.exists())

    def test_interrupt_after_one_chunk_then_resume(self):
        payload = os.urandom(protocol.XFTP_CHUNK_SIZES[0] + 100)
        offer, _blobs = self._seed_offer(payload)
        dest = os.path.join(self.dest_dir, "out.bin")

        orig_persist = self.m._xftp_dl_persist
        persist_n = {"n": 0}

        def persist_then_fail():
            persist_n["n"] += 1
            orig_persist()
            # Call 1 = admission record; call 2 = after first authenticated chunk.
            if persist_n["n"] >= 2:
                raise RuntimeError("simulated crash after first chunk commit")

        def get_ok(url, headers=None, timeout=None, stream=False):
            index = int(url.rstrip("/").split("/")[-1])
            data = xftp.get_chunk(offer["file_id"], index, offer["get_secret"])
            resp = mock.MagicMock()
            resp.status_code = 200
            resp.headers = {}
            resp.text = "ok"
            resp.content = data
            resp.iter_content = lambda chunk_size=65536: [data]
            resp.__enter__.return_value = resp
            resp.__exit__.return_value = False
            return resp

        with mock.patch("client_gui.requests.get", side_effect=get_ok):
            with mock.patch.object(self.m, "_xftp_dl_persist", side_effect=persist_then_fail):
                with mock.patch.object(self.m, "_pick_save_path", return_value=(dest, False)):
                    with mock.patch.object(self.m, "_reveal_path"):
                        out = self.m.download_xftp(offer["file_id"])
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("recoverable"))
        dl_id = out["download_id"]
        rec = self.m.state["pending_xftp_downloads"][dl_id]
        self.assertEqual(rec["next_index"], 1)
        self.assertEqual(rec["written"], protocol.XFTP_CHUNK_SIZES[0])
        self.assertTrue(os.path.isfile(rec["partial_path"]))

        # New client instance: restore encrypted state from keyfile.
        _user, _keys, _enc, state, _session = keyfile.load_keyfile(
            client_gui._key_path("dlalice"), "dl-pass"
        )
        self.m.state = state
        self.assertIn(dl_id, self.m.state["pending_xftp_downloads"])

        with mock.patch("client_gui.requests.get", side_effect=get_ok):
            with mock.patch.object(self.m, "_reveal_path"):
                out2 = self.m.resume_xftp_download(dl_id)
        self.assertTrue(out2["ok"], out2)
        with open(out2["path"], "rb") as f:
            self.assertEqual(f.read(), payload)
        self.assertNotIn(dl_id, self.m.state.get("pending_xftp_downloads") or {})

    def test_modified_partial_rejected(self):
        payload = os.urandom(protocol.XFTP_CHUNK_SIZES[0] * 2)
        offer, _ = self._seed_offer(payload)
        dest = os.path.join(self.dest_dir, "mod.bin")
        dl_id = "deadbeef"
        partial = os.path.join(self.m._xftp_dl_dir(), f"{dl_id}.partial")
        with open(partial, "wb") as f:
            f.write(b"\xff" * protocol.XFTP_CHUNK_SIZES[0])
        self.m.state["pending_xftp_downloads"][dl_id] = {
            "download_id": dl_id,
            "account": "dlalice",
            "file_id": offer["file_id"],
            "name": "resume.bin",
            "size": offer["size"],
            "chunk_size": offer["chunk_size"],
            "n_chunks": offer["n_chunks"],
            "sha256": offer["sha256"],
            "key_hex": offer["key"],
            "get_secret": offer["get_secret"],
            "expires": offer["expires"],
            "suite": protocol.XFTP_SUITE_V2,
            "destination": dest,
            "partial_path": partial,
            "next_index": 1,
            "written": protocol.XFTP_CHUNK_SIZES[0],
            "prefix_sha256": SHA256.new(
                b"\x00" * protocol.XFTP_CHUNK_SIZES[0]
            ).hexdigest(),
            "status": "downloading",
            "record_version": 1,
        }
        out = self.m.resume_xftp_download(dl_id)
        self.assertFalse(out["ok"])
        self.assertIn("no longer matches", out["error"])

    def test_same_size_corrupt_destination_not_accepted(self):
        payload = os.urandom(protocol.XFTP_CHUNK_SIZES[0] + 50)
        offer, _ = self._seed_offer(payload)
        dest = os.path.join(self.dest_dir, "corrupt.bin")
        with open(dest, "wb") as f:
            f.write(b"\xff" * offer["size"])
        dl_id = "cafebabe"
        partial = os.path.join(self.m._xftp_dl_dir(), f"{dl_id}.partial")
        open(partial, "wb").close()
        self.m.state["pending_xftp_downloads"][dl_id] = {
            "download_id": dl_id,
            "account": "dlalice",
            "file_id": offer["file_id"],
            "name": "resume.bin",
            "size": offer["size"],
            "chunk_size": offer["chunk_size"],
            "n_chunks": offer["n_chunks"],
            "sha256": offer["sha256"],
            "key_hex": offer["key"],
            "get_secret": offer["get_secret"],
            "expires": offer["expires"],
            "suite": protocol.XFTP_SUITE_V2,
            "destination": dest,
            "partial_path": partial,
            "next_index": 0,
            "written": 0,
            "prefix_sha256": SHA256.new().hexdigest(),
            "status": "downloading",
            "record_version": 1,
        }

        def get_ok(url, headers=None, timeout=None, stream=False):
            index = int(url.rstrip("/").split("/")[-1])
            data = xftp.get_chunk(offer["file_id"], index, offer["get_secret"])
            resp = mock.MagicMock()
            resp.status_code = 200
            resp.headers = {}
            resp.text = "ok"
            resp.content = data
            resp.iter_content = lambda chunk_size=65536: [data]
            resp.__enter__.return_value = resp
            resp.__exit__.return_value = False
            return resp

        with mock.patch("client_gui.requests.get", side_effect=get_ok):
            with mock.patch.object(self.m, "_reveal_path"):
                out = self.m.resume_xftp_download(dl_id)
        self.assertTrue(out.get("ok"), out)
        self.assertNotEqual(out.get("path"), dest)
        with open(out["path"], "rb") as f:
            self.assertEqual(f.read(), payload)
        with open(dest, "rb") as f:
            self.assertEqual(f.read(), b"\xff" * offer["size"])

    def test_verified_complete_destination_accepted(self):
        payload = os.urandom(200)
        offer, _ = self._seed_offer(payload)
        dest = os.path.join(self.dest_dir, "good.bin")
        with open(dest, "wb") as f:
            f.write(payload)
        dl_id = "goodcafe"
        self.m.state["pending_xftp_downloads"][dl_id] = {
            "download_id": dl_id,
            "account": "dlalice",
            "file_id": offer["file_id"],
            "name": "resume.bin",
            "size": offer["size"],
            "chunk_size": offer["chunk_size"],
            "n_chunks": offer["n_chunks"],
            "sha256": offer["sha256"],
            "key_hex": offer["key"],
            "get_secret": offer["get_secret"],
            "expires": offer["expires"],
            "suite": protocol.XFTP_SUITE_V2,
            "destination": dest,
            "partial_path": os.path.join(self.m._xftp_dl_dir(), f"{dl_id}.partial"),
            "next_index": offer["n_chunks"],
            "written": offer["size"],
            "prefix_sha256": offer["sha256"],
            "status": "downloading",
            "record_version": 1,
        }
        out = self.m.resume_xftp_download(dl_id)
        self.assertTrue(out.get("ok"), out)
        self.assertTrue(out.get("already_complete"))
        self.assertEqual(out.get("path"), dest)
        self.assertNotIn(dl_id, self.m.state.get("pending_xftp_downloads") or {})

    def test_already_complete_record_rejects_modified_same_size_bytes(self):
        """next_index==n_chunks is insufficient without SHA-256 match."""
        payload = os.urandom(180)
        offer, _ = self._seed_offer(payload)
        dest = os.path.join(self.dest_dir, "tampered.bin")
        with open(dest, "wb") as f:
            f.write(b"\xaa" * offer["size"])
        dl_id = "badf00d1"
        partial = os.path.join(self.m._xftp_dl_dir(), f"{dl_id}.partial")
        open(partial, "wb").close()
        self.m.state["pending_xftp_downloads"][dl_id] = {
            "download_id": dl_id,
            "account": "dlalice",
            "file_id": offer["file_id"],
            "name": "resume.bin",
            "size": offer["size"],
            "chunk_size": offer["chunk_size"],
            "n_chunks": offer["n_chunks"],
            "sha256": offer["sha256"],
            "key_hex": offer["key"],
            "get_secret": offer["get_secret"],
            "expires": offer["expires"],
            "suite": protocol.XFTP_SUITE_V2,
            "destination": dest,
            "partial_path": partial,
            "next_index": offer["n_chunks"],
            "written": offer["size"],
            "prefix_sha256": offer["sha256"],
            "status": "downloading",
            "record_version": 1,
        }

        def get_ok(url, headers=None, timeout=None, stream=False):
            index = int(url.rstrip("/").split("/")[-1])
            data = xftp.get_chunk(offer["file_id"], index, offer["get_secret"])
            resp = mock.MagicMock()
            resp.status_code = 200
            resp.headers = {}
            resp.text = "ok"
            resp.content = data
            resp.iter_content = lambda chunk_size=65536: [data]
            resp.__enter__.return_value = resp
            resp.__exit__.return_value = False
            return resp

        with mock.patch("client_gui.requests.get", side_effect=get_ok):
            with mock.patch.object(self.m, "_reveal_path"):
                out = self.m.resume_xftp_download(dl_id)
        self.assertTrue(out.get("ok"), out)
        self.assertFalse(out.get("already_complete"))
        self.assertNotEqual(out.get("path"), dest)
        with open(dest, "rb") as f:
            self.assertEqual(f.read(), b"\xaa" * offer["size"])
        with open(out["path"], "rb") as f:
            self.assertEqual(f.read(), payload)

    def test_completion_persist_failure_keeps_pending_after_verified_dest(self):
        payload = os.urandom(120)
        offer, _ = self._seed_offer(payload)
        dest = os.path.join(self.dest_dir, "keep.bin")
        with open(dest, "wb") as f:
            f.write(payload)
        dl_id = "persist01"
        self.m.state["pending_xftp_downloads"][dl_id] = {
            "download_id": dl_id,
            "account": "dlalice",
            "file_id": offer["file_id"],
            "name": "resume.bin",
            "size": offer["size"],
            "chunk_size": offer["chunk_size"],
            "n_chunks": offer["n_chunks"],
            "sha256": offer["sha256"],
            "key_hex": offer["key"],
            "get_secret": offer["get_secret"],
            "expires": offer["expires"],
            "suite": protocol.XFTP_SUITE_V2,
            "destination": dest,
            "partial_path": os.path.join(self.m._xftp_dl_dir(), f"{dl_id}.partial"),
            "next_index": offer["n_chunks"],
            "written": offer["size"],
            "prefix_sha256": offer["sha256"],
            "status": "downloading",
            "record_version": 1,
        }
        with mock.patch.object(
            self.m, "_xftp_dl_persist", side_effect=RuntimeError("disk full")
        ):
            out = self.m.resume_xftp_download(dl_id)
        self.assertFalse(out["ok"])
        self.assertEqual(out.get("code"), "persist_failed")
        self.assertTrue(out.get("already_complete"))
        self.assertIn(dl_id, self.m.state["pending_xftp_downloads"])


if __name__ == "__main__":
    unittest.main()
