"""XFTP offer key rides inside sealed-pq-v1 (PQC-M09-01)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pq_client
import pq_identity
import protocol


class TestPqXftpOffer(unittest.TestCase):
    def test_xftp_offer_roundtrip_under_pq_envelope(self):
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        bob_bundle = pq_identity.sign_identity_bundle("bobby", bob)
        alice_bundle = pq_identity.sign_identity_bundle("alice", alice)
        key = os.urandom(32)
        offer = {
            "name": "big.bin",
            "mime": "application/octet-stream",
            "size": protocol.XFTP_CHUNK_SIZES[0],
            "chunk_size": protocol.XFTP_CHUNK_SIZES[0],
            "n_chunks": 1,
            "sha256": "ab" * 32,
            "file_id": "cd" * 16,
            "get_secret": "ef" * 32,
            "key": key.hex(),
            "expires": 2_000_000_000,
        }
        packed = protocol.pack_xftp(offer)
        env, err = pq_client.seal_message(
            packed,
            sender_keys=alice,
            recipient_pubs=bob_bundle,
            sender="alice",
            recipient="bobby",
        )
        self.assertIsNone(err)
        pt, ok, reason = pq_client.open_message(
            env,
            recipient_keys=bob,
            sender_pubs=alice_bundle,
            expected_recipient="bobby",
        )
        self.assertTrue(ok, reason)
        inner = protocol.parse_inner(pt)
        self.assertEqual(inner["kind"], "xftp")
        self.assertEqual(inner["key"], key.hex())
        self.assertEqual(inner["file_id"], offer["file_id"])

    def test_cross_suite_xftp_refused(self):
        alice = pq_identity.generate_pq_identity()
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs = protocol.public_keys_from(classical)
        env, err = pq_client.seal_message(
            protocol.pack_xftp(
                {
                    "name": "big.bin",
                    "mime": "application/octet-stream",
                    "size": protocol.XFTP_CHUNK_SIZES[0],
                    "chunk_size": protocol.XFTP_CHUNK_SIZES[0],
                    "n_chunks": 1,
                    "sha256": "ab" * 32,
                    "file_id": "cd" * 16,
                    "get_secret": "ef" * 32,
                    "key": "aa" * 32,
                    "expires": 2_000_000_000,
                }
            ),
            sender_keys=alice,
            recipient_pubs=pubs,
            sender="alice",
            recipient="carol",
        )
        self.assertIsNone(env)
        self.assertIn("Suite mismatch", err)


if __name__ == "__main__":
    unittest.main()
