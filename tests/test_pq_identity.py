"""Tests for PQ identity bundles (M05)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pq_envelope
import pq_identity


class TestPqIdentity(unittest.TestCase):
    def test_bundle_roundtrip_and_binding(self):
        ident = pq_identity.generate_pq_identity()
        bundle = pq_identity.sign_identity_bundle("alice", ident)
        self.assertTrue(pq_identity.verify_identity_bundle(bundle))
        bad = dict(bundle)
        bad["username"] = "mallory"
        self.assertFalse(pq_identity.verify_identity_bundle(bad))

    def test_fingerprint_stable(self):
        ident = pq_identity.generate_pq_identity()
        bundle = pq_identity.sign_identity_bundle("bob", ident)
        fp = pq_identity.public_fingerprint(bundle)
        self.assertEqual(len(fp), 64)
        self.assertEqual(fp, pq_identity.public_fingerprint(bundle))

    def test_tampered_kem_public_fails(self):
        ident = pq_identity.generate_pq_identity()
        bundle = pq_identity.sign_identity_bundle("carol", ident)
        raw = bytearray(__import__("base64").b64decode(bundle["kem_public"]))
        raw[0] ^= 1
        bundle["kem_public"] = __import__("base64").b64encode(raw).decode()
        self.assertFalse(pq_identity.verify_identity_bundle(bundle))

    def test_compose_with_envelope(self):
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        alice_keys = pq_identity.keys_for_envelope(alice)
        bob_keys = pq_identity.keys_for_envelope(bob)
        env = pq_envelope.seal(
            b"pq dm",
            sender="alice",
            recipient="bob",
            recipient_kem_public=bob_keys["kem_public"],
            sender_sig_secret_seed=alice_keys["sig_secret_seed"],
        )
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bob",
            recipient_kem_secret_seed=bob_keys["kem_secret_seed"],
            sender_sig_public=alice_keys["sig_public"],
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, b"pq dm")

    def test_rejects_extra_fields(self):
        ident = pq_identity.generate_pq_identity()
        bundle = pq_identity.sign_identity_bundle("dave", ident)
        bundle["rsa"] = "nope"
        self.assertFalse(pq_identity.verify_identity_bundle(bundle))


if __name__ == "__main__":
    unittest.main()
