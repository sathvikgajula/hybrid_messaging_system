"""Adversarial / negative tests for PQ envelope and auth (PQC-M13-01)."""
import base64
import os
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pq_auth
import pq_envelope
import pq_identity
from crypto_backend import kem, signatures


class TestPqAdversarial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = pq_identity.generate_pq_identity()
        cls.bob = pq_identity.generate_pq_identity()
        cls.alice_keys = pq_identity.keys_for_envelope(cls.alice)
        cls.bob_keys = pq_identity.keys_for_envelope(cls.bob)

    def _seal(self, pt=b"payload"):
        return pq_envelope.seal(
            pt,
            sender="alice",
            recipient="bobby",
            recipient_kem_public=self.bob_keys["kem_public"],
            sender_sig_secret_seed=self.alice_keys["sig_secret_seed"],
        )

    def test_wrong_recipient_rejected(self):
        env = self._seal()
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="carol",
            recipient_kem_secret_seed=self.bob_keys["kem_secret_seed"],
            sender_sig_public=self.alice_keys["sig_public"],
        )
        self.assertFalse(ok)

    def test_suite_downgrade_field_rejected(self):
        env = self._seal()
        env["suite"] = "rsa"
        ok, reason = pq_envelope.verify_send_envelope(
            "alice", "bobby", env, self.alice_keys["sig_public"]
        )
        self.assertFalse(ok)

    def test_extra_critical_field_rejected(self):
        env = self._seal()
        env["evil"] = "1"
        ok, reason = pq_envelope.verify_send_envelope(
            "alice", "bobby", env, self.alice_keys["sig_public"]
        )
        self.assertFalse(ok)

    def test_truncated_kem_ct_rejected(self):
        env = self._seal()
        env["kem_ct"] = base64.b64encode(b"\x00" * 16).decode()
        # Fix signature would be needed for verify path — open should fail closed
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bobby",
            recipient_kem_secret_seed=self.bob_keys["kem_secret_seed"],
            sender_sig_public=self.alice_keys["sig_public"],
        )
        self.assertFalse(ok)

    def test_sender_substitution_fails_sig(self):
        env = self._seal()
        env["sender"] = "mallory"
        ok, reason = pq_envelope.verify_send_envelope(
            "mallory", "bobby", env, self.alice_keys["sig_public"]
        )
        self.assertFalse(ok)

    def test_auth_replay_window(self):
        with patch("pq_auth.time.time", return_value=1_700_000_000.0):
            payload = pq_auth.auth_payload(
                "alice", self.alice["sig"]["secret_seed"], purpose="inbox"
            )
        with patch("pq_auth.time.time", return_value=1_700_000_000.0 + 10_000):
            self.assertFalse(
                pq_auth.verify_auth(
                    payload["username"],
                    payload["timestamp"],
                    payload["nonce"],
                    payload["signature"],
                    self.alice["sig"]["public"],
                    purpose="inbox",
                )
            )

    def test_identity_bundle_key_swap_fails(self):
        bundle = pq_identity.sign_identity_bundle("alice", self.alice)
        other = kem.generate_kem_keypair()
        bundle["kem_public"] = base64.b64encode(other.public_key).decode()
        self.assertFalse(pq_identity.verify_identity_bundle(bundle))


if __name__ == "__main__":
    unittest.main()
