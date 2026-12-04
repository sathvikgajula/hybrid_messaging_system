"""Client PQ activation helpers (PQC-M07-01)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import keyfile
import pq_client
import pq_identity
import protocol


class TestPqClient(unittest.TestCase):
    def test_keyfile_roundtrip_pq(self):
        ident = pq_identity.generate_pq_identity()
        stored = pq_client.serialize_keys_for_keyfile(ident)
        path = tempfile.mktemp(suffix=".json")
        try:
            keyfile.save_keyfile(path, "alice", stored, "passphrase-ok")
            user, keys, _, _, _session = keyfile.load_keyfile(
                path, "passphrase-ok", require_encrypted=True
            )
            restored = pq_client.deserialize_keys_from_keyfile(keys)
            self.assertEqual(user, "alice")
            self.assertTrue(pq_client.is_pq_keys(restored))
            self.assertEqual(restored["sig"]["secret_seed"], ident["sig"]["secret_seed"])
            self.assertEqual(restored["kem"]["public"], ident["kem"]["public"])
        finally:
            os.unlink(path)

    def test_seal_open_pq_peers(self):
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        bob_bundle = pq_identity.sign_identity_bundle("bob", bob)
        env, err = pq_client.seal_message(
            "hello",
            sender_keys=alice,
            recipient_pubs=bob_bundle,
            sender="alice",
            recipient="bob",
        )
        self.assertIsNone(err)
        alice_bundle = pq_identity.sign_identity_bundle("alice", alice)
        pt, ok, reason = pq_client.open_message(
            env,
            recipient_keys=bob,
            sender_pubs=alice_bundle,
            expected_recipient="bob",
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, "hello")

    def test_refuse_cross_suite(self):
        alice = pq_identity.generate_pq_identity()
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs = protocol.public_keys_from(classical)
        env, err = pq_client.seal_message(
            "nope",
            sender_keys=alice,
            recipient_pubs=pubs,
            sender="alice",
            recipient="carol",
        )
        self.assertIsNone(env)
        self.assertIn("Suite mismatch", err)

    def test_default_suite_pq(self):
        os.environ.pop(pq_client.DEFAULT_SUITE_ENV, None)
        os.environ.pop(pq_client.ALLOW_CLASSICAL_SIGNUP_ENV, None)
        self.assertEqual(pq_client.default_suite_id(), pq_client.SUITE_PQ)
        # Legacy env alone is insufficient after COR-08.
        os.environ[pq_client.DEFAULT_SUITE_ENV] = "rsa"
        self.assertEqual(pq_client.default_suite_id(), pq_client.SUITE_PQ)
        os.environ[pq_client.ALLOW_CLASSICAL_SIGNUP_ENV] = "1"
        self.assertEqual(pq_client.default_suite_id(), "rsa")
        os.environ.pop(pq_client.DEFAULT_SUITE_ENV, None)
        os.environ.pop(pq_client.ALLOW_CLASSICAL_SIGNUP_ENV, None)

    def test_classical_roundtrip_still_works(self):
        os.environ[pq_client.EDUCATIONAL_RELAY_ENV] = "1"
        os.environ[pq_client.ALLOW_CLASSICAL_MESSAGING_ENV] = "1"
        try:
            alice = protocol.generate_user_keys(1024, rsa_only=True)
            bob = protocol.generate_user_keys(1024, rsa_only=True)
            pubs = protocol.public_keys_from(bob)
            env, err = pq_client.seal_message(
                "classic",
                sender_keys=alice,
                recipient_pubs=pubs,
                sender="alice",
                recipient="bob",
            )
        finally:
            os.environ.pop(pq_client.ALLOW_CLASSICAL_MESSAGING_ENV, None)
            os.environ.pop(pq_client.EDUCATIONAL_RELAY_ENV, None)
        self.assertIsNone(err)
        pt, ok, reason = pq_client.open_message(
            env,
            recipient_keys=bob,
            sender_pubs=protocol.public_keys_from(alice),
            expected_recipient="bob",
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, "classic")


if __name__ == "__main__":
    unittest.main()
