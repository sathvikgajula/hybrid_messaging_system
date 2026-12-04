"""Attachment storage key must remain stable across store/load/restart."""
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


class TestBlobKeyStability(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp
        self.keys = pq_identity.generate_pq_identity()
        self.m = client_gui.Messenger.__new__(client_gui.Messenger)
        self.m.lock = threading.RLock()
        self.m.username = "blobuser"
        self.m.keys = self.keys
        self.m.passphrase = "blob-pass"
        self.m._key_session = None
        self.m.state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": {},
            "pending_membership": {},
        }
        keyfile.save_keyfile(
            client_gui._key_path("blobuser"),
            "blobuser",
            pq_client.serialize_keys_for_keyfile(self.keys),
            "blob-pass",
            self.m.state,
        )

    def tearDown(self):
        client_gui.DATA_DIR = self._old

    def _reload(self):
        _user, keys, _enc, state, _session = keyfile.load_keyfile(
            client_gui._key_path("blobuser"), "blob-pass"
        )
        m2 = client_gui.Messenger.__new__(client_gui.Messenger)
        m2.lock = threading.RLock()
        m2.username = "blobuser"
        m2.keys = pq_client.deserialize_keys_from_keyfile(keys)
        m2.passphrase = "blob-pass"
        m2._key_session = None
        m2.state = state
        return m2

    def test_key_stable_across_multiple_attachments_and_restart(self):
        k1 = self.m._blob_key()
        d1 = "a" * 64
        d2 = "b" * 64
        # Use hex-looking digests that match _BLOB_ID_RE
        digest1 = "a" * 64
        digest2 = "b" * 64
        self.m._store_blob(digest1, b"file-one-bytes")
        k2 = self.m._blob_key()
        self.assertEqual(k1, k2)
        self.m._store_blob(digest2, b"file-two-bytes")
        k3 = self.m._blob_key()
        self.assertEqual(k1, k3)
        self.assertEqual(self.m._load_blob(digest1), b"file-one-bytes")
        self.assertEqual(self.m._load_blob(digest2), b"file-two-bytes")

        m2 = self._reload()
        k4 = m2._blob_key()
        self.assertEqual(k1, k4)
        self.assertEqual(m2._load_blob(digest1), b"file-one-bytes")
        self.assertEqual(m2._load_blob(digest2), b"file-two-bytes")
        # Key hex in state unchanged
        self.assertEqual(self.m.state["blob_key"], m2.state["blob_key"])

    def test_persist_failure_does_not_keep_unpersisted_key(self):
        with mock.patch.object(self.m, "_persist", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.m._blob_key()
        self.assertNotIn("blob_key", self.m.state)

    def test_missing_key_with_existing_blobs_fails_closed(self):
        digest = "c" * 64
        self.m._store_blob(digest, b"secret-attachment")
        key_hex = self.m.state["blob_key"]
        # Simulate corruption / wipe of key while ciphertext remains.
        self.m.state["blob_key"] = "zz" * 32  # invalid hex length ok but bad hex
        # Force invalid: wrong length
        self.m.state["blob_key"] = "ab" * 10
        with self.assertRaises(RuntimeError) as ctx:
            self.m._blob_key()
        self.assertIn("missing or corrupted", str(ctx.exception).lower())
        # Must not overwrite recoverable key material when fail-closed
        # (we already wiped it in this sim — ensure no new valid key invented
        # that would look successful).
        self.assertNotEqual(self.m.state.get("blob_key"), key_hex)
        self.assertFalse(
            isinstance(self.m.state.get("blob_key"), str)
            and len(self.m.state.get("blob_key")) == 64
            and all(c in "0123456789abcdef" for c in self.m.state["blob_key"])
        )

    def test_corrupted_ciphertext_does_not_rotate_key(self):
        digest = "d" * 64
        self.m._store_blob(digest, b"good")
        key_before = self.m.state["blob_key"]
        path = self.m._blob_path(digest)
        with open(path, "w") as f:
            f.write("not-valid-ciphertext")
        self.assertIsNone(self.m._load_blob(digest))
        self.assertEqual(self.m.state["blob_key"], key_before)

    def test_account_separation(self):
        other = client_gui.Messenger.__new__(client_gui.Messenger)
        other.lock = threading.RLock()
        other.username = "otherblob"
        other.keys = pq_identity.generate_pq_identity()
        other.passphrase = "other-pass"
        other._key_session = None
        other.state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": {},
            "pending_membership": {},
        }
        keyfile.save_keyfile(
            client_gui._key_path("otherblob"),
            "otherblob",
            pq_client.serialize_keys_for_keyfile(other.keys),
            "other-pass",
            other.state,
        )
        k_a = self.m._blob_key()
        k_b = other._blob_key()
        self.assertNotEqual(k_a, k_b)
        digest = "e" * 64
        self.m._store_blob(digest, b"alice-only")
        self.assertIsNone(other._load_blob(digest))

    def test_store_write_failure_leaves_no_partial(self):
        digest = "f" * 64
        path = self.m._blob_path(digest)
        real_replace = os.replace

        def boom_replace(src, dst):
            raise OSError("replace failed")

        with mock.patch("os.replace", side_effect=boom_replace):
            with self.assertRaises(OSError):
                self.m._store_blob(digest, b"data")
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(path + ".tmp"))
        # Key still stable for retry
        k = self.m._blob_key()
        self.m._store_blob(digest, b"data")
        self.assertEqual(self.m._load_blob(digest), b"data")
        self.assertEqual(self.m._blob_key(), k)


if __name__ == "__main__":
    unittest.main()
