"""COR-09: unlocked session skips PBKDF2 on routine keyfile persistence."""
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import keyfile
import pq_client
import pq_identity


class TestCorPersistSession(unittest.TestCase):
    def test_second_save_skips_pbkdf2(self):
        ident = pq_identity.generate_pq_identity()
        stored = pq_client.serialize_keys_for_keyfile(ident)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "alice.keys")
            session = keyfile.save_keyfile(path, "alice", stored, "passphrase-ok", {"tofu": {}})
            self.assertIn("key", session)
            with patch.object(keyfile, "_derive_key", side_effect=AssertionError("PBKDF2")):
                session2 = keyfile.save_keyfile(
                    path,
                    "alice",
                    stored,
                    "passphrase-ok",
                    {"tofu": {"bob": "x" * 64}},
                    session=session,
                )
            user, keys, enc, state, loaded_session = keyfile.load_keyfile(
                path, "passphrase-ok", require_encrypted=True
            )
            self.assertTrue(enc)
            self.assertEqual(user, "alice")
            self.assertEqual(state["tofu"]["bob"], "x" * 64)
            self.assertEqual(loaded_session["salt"], session2["salt"])

    def test_warm_persist_faster_than_cold(self):
        """Behavioral sanity vs docs/SMOKE_BENCH_CHECKPOINT.md warm-path claim."""
        ident = pq_identity.generate_pq_identity()
        stored = pq_client.serialize_keys_for_keyfile(ident)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "alice.keys")
            t0 = time.perf_counter()
            session = keyfile.save_keyfile(
                path, "alice", stored, "passphrase-ok", {"n": 0}
            )
            cold_ms = (time.perf_counter() - t0) * 1000
            t1 = time.perf_counter()
            keyfile.save_keyfile(
                path, "alice", stored, "passphrase-ok", {"n": 1}, session=session
            )
            warm_ms = (time.perf_counter() - t1) * 1000
        # Warm path must be clearly cheaper than cold PBKDF2 (200k iters).
        self.assertLess(warm_ms, cold_ms)
        self.assertLess(warm_ms, 50.0)


if __name__ == "__main__":
    unittest.main()
