"""Unit tests for ML-DSA purpose-bound relay auth (#15)."""
import os
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pq_auth
import pq_identity
import protocol


class TestPqAuth(unittest.TestCase):
    def setUp(self):
        self.identity = pq_identity.generate_pq_identity()
        self.seed = self.identity["sig"]["secret_seed"]
        self.public = self.identity["sig"]["public"]

    def test_roundtrip_inbox(self):
        payload = pq_auth.auth_payload("alice", self.seed, purpose="inbox")
        self.assertEqual(payload["auth"], "sealed-pq-auth-v2")
        self.assertEqual(payload["suite"], "sealed-pq-v1")
        self.assertEqual(payload.get("after_id"), 0)
        self.assertTrue(
            pq_auth.verify_auth(
                payload["username"],
                payload["timestamp"],
                payload["nonce"],
                payload["signature"],
                self.public,
                purpose="inbox",
                params={"after_id": 0},
            )
        )
        # Mutating a bound parameter must invalidate authorization.
        self.assertFalse(
            pq_auth.verify_auth(
                payload["username"],
                payload["timestamp"],
                payload["nonce"],
                payload["signature"],
                self.public,
                purpose="inbox",
                params={"after_id": 99},
            )
        )

    def test_purpose_mismatch_rejected(self):
        payload = pq_auth.auth_payload("alice", self.seed, purpose="inbox")
        self.assertFalse(
            pq_auth.verify_auth(
                payload["username"],
                payload["timestamp"],
                payload["nonce"],
                payload["signature"],
                self.public,
                purpose="ice",
            )
        )

    def test_stale_timestamp_rejected(self):
        stale_now = 1_700_000_000.0
        with patch("pq_auth.time.time", return_value=stale_now):
            payload = pq_auth.auth_payload("alice", self.seed, purpose="ws")
        # Advance wall clock past AUTH_WINDOW while keeping signed fields.
        with patch(
            "pq_auth.time.time",
            return_value=stale_now + protocol.AUTH_WINDOW_SECONDS + 10,
        ):
            self.assertFalse(
                pq_auth.verify_auth(
                    payload["username"],
                    payload["timestamp"],
                    payload["nonce"],
                    payload["signature"],
                    self.public,
                    purpose="ws",
                )
            )

    def test_wrong_public_key_rejected(self):
        other = pq_identity.generate_pq_identity()
        payload = pq_auth.auth_payload("alice", self.seed, purpose="inbox")
        self.assertFalse(
            pq_auth.verify_auth(
                payload["username"],
                payload["timestamp"],
                payload["nonce"],
                payload["signature"],
                other["sig"]["public"],
                purpose="inbox",
            )
        )

    def test_is_pq_public_keys(self):
        bundle = pq_identity.sign_identity_bundle("alice", self.identity)
        self.assertTrue(pq_auth.is_pq_public_keys(bundle))
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        self.assertFalse(pq_auth.is_pq_public_keys(protocol.public_keys_from(classical)))

    def test_sig_context_purpose_bound(self):
        self.assertEqual(pq_auth.sig_context("inbox"), b"auth/inbox")
        self.assertEqual(pq_auth.sig_context("ws"), b"auth/ws")
        with self.assertRaises(ValueError):
            pq_auth.sig_context("not-a-purpose")


if __name__ == "__main__":
    unittest.main()
