"""COR-11: relay process-crash durability around chunk write / readiness meta.

Distinguishes process-crash recovery (same machine, surviving filesystem) from
power-loss durability. These tests kill a child process between durable steps
and verify the parent recovers via identical-ciphertext retransmission.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import protocol
import xftp
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes


_CHILD_CRASH_AFTER_CHUNK = textwrap.dedent(
    r"""
    import os, sys, json
    sys.path.insert(0, os.environ["SEALED_REPO_ROOT"])
    import protocol, xftp

    root = os.environ["SEALED_XFTP_DIR"]
    info = json.loads(os.environ["SEALED_XFTP_INFO"])
    blob = bytes.fromhex(os.environ["SEALED_XFTP_BLOB"])
    # Crash after durable chunk bytes land, before readiness meta is written.
    path = xftp._chunk_path(info["file_id"], 0)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    os._exit(99)
    """
)


_CHILD_CRASH_DURING_META = textwrap.dedent(
    r"""
    import os, sys, json
    sys.path.insert(0, os.environ["SEALED_REPO_ROOT"])
    import xftp

    info = json.loads(os.environ["SEALED_XFTP_INFO"])
    blob = bytes.fromhex(os.environ["SEALED_XFTP_BLOB"])

    real_save = xftp._save_meta

    def crash_save(file_id, meta):
        # Write tmp meta then die before atomic replace — simulates crash mid-meta.
        path = xftp._meta_path(file_id)
        tmp = path + ".tmp"
        import json as _json
        with open(tmp, "w", encoding="utf-8") as f:
            _json.dump(meta, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os._exit(98)

    xftp._save_meta = crash_save
    try:
        xftp.put_chunk(info["file_id"], 0, info["put_secret"], blob)
    except SystemExit:
        raise
    sys.exit(1)
    """
)


class TestRelayProcessCrash(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = self.tmp
        self.repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.chunk = protocol.XFTP_CHUNK_SIZES[0]
        self.info = xftp.create(self.chunk, 1, owner="crashalice")
        self.key = get_random_bytes(32)
        self.plain = get_random_bytes(self.chunk)
        self.blob = protocol.xftp_seal_chunk(
            self.plain,
            self.key,
            0,
            file_id=self.info["file_id"],
            suite=protocol.XFTP_SUITE_V2,
        )

    def tearDown(self):
        for root, dirs, files in os.walk(self.tmp, topdown=False):
            for name in files:
                try:
                    os.unlink(os.path.join(root, name))
                except OSError:
                    pass
            for name in dirs:
                try:
                    os.rmdir(os.path.join(root, name))
                except OSError:
                    pass
        try:
            os.rmdir(self.tmp)
        except OSError:
            pass

    def _run_child(self, source: str) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["SEALED_REPO_ROOT"] = self.repo
        env["SEALED_XFTP_DIR"] = self.tmp
        import json

        env["SEALED_XFTP_INFO"] = json.dumps(self.info)
        env["SEALED_XFTP_BLOB"] = self.blob.hex()
        return subprocess.run(
            [sys.executable, "-c", source],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_crash_after_chunk_write_repairs_identical_rejects_divergent(self):
        proc = self._run_child(_CHILD_CRASH_AFTER_CHUNK)
        self.assertEqual(proc.returncode, 99, proc.stderr)
        path = xftp._chunk_path(self.info["file_id"], 0)
        self.assertTrue(os.path.isfile(path))
        meta = xftp._load_meta(self.info["file_id"])
        self.assertFalse(meta["ready"][0])

        other = protocol.xftp_seal_chunk(
            get_random_bytes(self.chunk),
            self.key,
            0,
            file_id=self.info["file_id"],
            suite=protocol.XFTP_SUITE_V2,
        )
        with self.assertRaises(ValueError):
            xftp.put_chunk(self.info["file_id"], 0, self.info["put_secret"], other)

        again = xftp.put_chunk(
            self.info["file_id"], 0, self.info["put_secret"], self.blob
        )
        self.assertTrue(again.get("resumed"))
        meta2 = xftp._load_meta(self.info["file_id"])
        self.assertTrue(meta2["ready"][0])
        got = xftp.get_chunk(self.info["file_id"], 0, self.info["get_secret"])
        self.assertEqual(got, self.blob)
        opened = protocol.xftp_open_chunk(
            got,
            self.key,
            0,
            file_id=self.info["file_id"],
            suite=protocol.XFTP_SUITE_V2,
        )
        self.assertEqual(opened, self.plain)

    def test_crash_during_meta_tmp_leaves_chunk_recoverable(self):
        proc = self._run_child(_CHILD_CRASH_DURING_META)
        self.assertEqual(proc.returncode, 98, proc.stderr)
        path = xftp._chunk_path(self.info["file_id"], 0)
        self.assertTrue(os.path.isfile(path))
        meta = xftp._load_meta(self.info["file_id"])
        self.assertFalse(meta["ready"][0])
        # Orphan .tmp meta must not be treated as committed readiness.
        tmp_meta = xftp._meta_path(self.info["file_id"]) + ".tmp"
        self.assertTrue(os.path.isfile(tmp_meta))

        repaired = xftp.put_chunk(
            self.info["file_id"], 0, self.info["put_secret"], self.blob
        )
        self.assertTrue(repaired.get("resumed"))
        self.assertTrue(xftp._load_meta(self.info["file_id"])["ready"][0])
        # Recipient reconstruction after recovery.
        got = xftp.get_chunk(self.info["file_id"], 0, self.info["get_secret"])
        self.assertEqual(
            protocol.xftp_open_chunk(
                got,
                self.key,
                0,
                file_id=self.info["file_id"],
                suite=protocol.XFTP_SUITE_V2,
            ),
            self.plain,
        )


class TestPaddedFinalCommitPending(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = None
        import client_gui

        self.client_gui = client_gui
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        os.environ["SEALED_XFTP_DIR"] = os.path.join(self.tmp, "xftp")
        os.makedirs(os.environ["SEALED_XFTP_DIR"], exist_ok=True)

    def tearDown(self):
        if self._old is not None:
            self.client_gui.DATA_DIR = self._old

    def test_final_partial_source_chunk_reconciles_exact_ciphertext(self):
        """Final source size not divisible by chunk; padding must not advance source."""
        import base64
        import threading
        from unittest import mock

        import client_gui
        import keyfile
        import pq_client
        import pq_identity

        chunk = protocol.XFTP_CHUNK_SIZES[0]
        source = b"FINAL-PARTIAL-BYTES-ONLY"  # not divisible by chunk size
        assert len(source) < chunk
        assert len(source) % chunk != 0
        padded = source + (b"\x00" * (chunk - len(source)))
        keys = pq_identity.generate_pq_identity()
        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m.lock = threading.RLock()
        m.username = "padalice"
        m.keys = keys
        m.passphrase = "pad-pass"
        m._key_session = None
        m.state = {
            "seen": [],
            "rejected": [],
            "chats": {
                "dm:padbob": {
                    "type": "dm",
                    "title": "padbob",
                    "members": ["padalice", "padbob"],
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
            client_gui._key_path("padalice"),
            "padalice",
            pq_client.serialize_keys_for_keyfile(keys),
            "pad-pass",
            m.state,
        )
        info = xftp.create(chunk, 1, owner="padalice")
        key = get_random_bytes(32)
        fid = info["file_id"]
        cipher = protocol.xftp_seal_chunk(
            padded, key, 0, file_id=fid, suite=protocol.XFTP_SUITE_V2
        )
        # Relay already accepted; local persist of progress failed.
        xftp.put_chunk(fid, 0, info["put_secret"], cipher)
        source_digest = SHA256.new(source).hexdigest()
        pending_before = bytes(cipher)
        m._xftp_tx = {
            "chat_id": "dm:padbob",
            "name": "partial.bin",
            "mime": "application/octet-stream",
            "size": len(source),
            "chunk_size": chunk,
            "n_chunks": 1,
            "file_id": fid,
            "put_secret": info["put_secret"],
            "get_secret": info["get_secret"],
            "expires": info["expires"],
            "key": key,
            "hasher": SHA256.new(source),
            "hasher_digest": source_digest,
            "buf": bytearray(source),
            "index": 0,
            "received": len(source),
            "accepted_offset": 0,
            "publication": "relay_accepted_commit_pending",
            "suite": protocol.XFTP_SUITE_V2,
            "pending_cipher": {
                0: cipher,
                "_plain_hash": {0: SHA256.new(padded).digest()},
            },
            "needs_source": False,
            "record_version": 2,
        }
        # New source must not be consumed while commit pending.
        refuse = m.xftp_push(fid, base64.b64encode(b"X" * 8).decode())
        self.assertFalse(refuse["ok"])
        self.assertEqual(refuse["code"], "commit_pending")
        self.assertEqual(bytes(m._xftp_tx["buf"]), source)

        put_bodies = []

        def fake_put(url, headers=None, data=None, timeout=None):
            put_bodies.append(bytes(data or b""))
            # Identical retransmission repairs readiness (already ready here).
            xftp.put_chunk(fid, 0, info["put_secret"], bytes(data))
            return mock.Mock(status_code=200, headers={}, text="ok")

        with mock.patch("client_gui.requests.put", side_effect=fake_put):
            with mock.patch.object(m, "_xftp_persist_state"):
                out = m.xftp_reconcile_commit(fid)
        self.assertTrue(out.get("ok"), out)
        self.assertEqual(put_bodies, [pending_before], "must retransmit exact ciphertext")
        self.assertEqual(m._xftp_tx["accepted_offset"], len(source))
        self.assertNotEqual(
            m._xftp_tx["accepted_offset"],
            chunk,
            "padding must not advance accepted source progress",
        )
        self.assertEqual(m._xftp_tx["index"], 1)
        self.assertEqual(len(m._xftp_tx["buf"]), 0)
        # Exact ciphertext still on relay; recipient reconstructs padded wire then
        # truncates to offer size (source bytes only — padding not hashed).
        got = xftp.get_chunk(fid, 0, info["get_secret"])
        self.assertEqual(got, pending_before)
        opened = protocol.xftp_open_chunk(
            got, key, 0, file_id=fid, suite=protocol.XFTP_SUITE_V2
        )
        self.assertEqual(opened, padded)
        self.assertEqual(opened[: len(source)], source)
        self.assertEqual(SHA256.new(source).hexdigest(), source_digest)


class TestRepresentativeTransferTiming(unittest.TestCase):
    """Honest single-sample timing — not a p99 claim."""

    def test_10mib_local_relay_roundtrip_timing(self):
        tmp = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = tmp
        try:
            chunk = protocol.XFTP_CHUNK_SIZES[0]
            size = 10 * 1024 * 1024
            n_chunks = protocol.xftp_chunk_count(size, chunk)
            info = xftp.create(chunk, n_chunks, owner="benchalice")
            key = get_random_bytes(32)
            # Deterministic compressible-ish payload without holding 10MiB twice.
            hasher = SHA256.new()
            t0 = time.perf_counter()
            for i in range(n_chunks):
                start = i * chunk
                n = min(chunk, size - start)
                block = bytes((i + j) % 256 for j in range(n))
                hasher.update(block)
                if n < chunk:
                    block = block + (b"\x00" * (chunk - n))
                blob = protocol.xftp_seal_chunk(
                    block, key, i, file_id=info["file_id"], suite=protocol.XFTP_SUITE_V2
                )
                xftp.put_chunk(info["file_id"], i, info["put_secret"], blob)
            upload_s = time.perf_counter() - t0
            expect = hasher.hexdigest()
            out_hasher = SHA256.new()
            t1 = time.perf_counter()
            for i in range(n_chunks):
                blob = xftp.get_chunk(info["file_id"], i, info["get_secret"])
                plain = protocol.xftp_open_chunk(
                    blob,
                    key,
                    i,
                    file_id=info["file_id"],
                    suite=protocol.XFTP_SUITE_V2,
                )
                start = i * chunk
                n = min(chunk, size - start)
                out_hasher.update(plain[:n])
            download_s = time.perf_counter() - t1
            self.assertEqual(out_hasher.hexdigest(), expect)
            # Sanity bounds only — environment-dependent; do not treat as SLO.
            self.assertLess(upload_s, 120.0)
            self.assertLess(download_s, 120.0)
            # Emit for status/docs collectors (unittest -v shows this).
            print(
                f"COR-11 10MiB local relay: upload={upload_s:.3f}s "
                f"download={download_s:.3f}s chunks={n_chunks} "
                f"chunk_size={chunk}"
            )
        finally:
            for root, dirs, files in os.walk(tmp, topdown=False):
                for name in files:
                    try:
                        os.unlink(os.path.join(root, name))
                    except OSError:
                        pass
                for name in dirs:
                    try:
                        os.rmdir(os.path.join(root, name))
                    except OSError:
                        pass
            try:
                os.rmdir(tmp)
            except OSError:
                pass


if __name__ == "__main__":
    unittest.main()
