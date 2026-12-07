"""Tests for sealed-pq-v1 envelopes (M04)."""
import base64
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_backend import kem, signatures
import pq_envelope


class TestPqEnvelope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice_kem = kem.generate_kem_keypair()
        cls.bob_kem = kem.generate_kem_keypair()
        cls.alice_sig = signatures.generate_sig_keypair()
        cls.bob_sig = signatures.generate_sig_keypair()

    def test_roundtrip(self):
        env = pq_envelope.seal(
            b"hello bob",
            sender="alice",
            recipient="bob",
            recipient_kem_public=self.bob_kem.public_key,
            sender_sig_secret_seed=self.alice_sig.secret_seed,
        )
        self.assertEqual(env["suite"], "sealed-pq-v1")
        self.assertEqual(env["v"], 1)
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bob",
            recipient_kem_secret_seed=self.bob_kem.secret_seed,
            sender_sig_public=self.alice_sig.public_key,
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, b"hello bob")

    def test_relay_and_recipient_enforce_same_ciphertext_bounds(self):
        with patch.object(pq_envelope, "MAX_PLAINTEXT", 2):
            for content in (b"", b"ab"):
                env = pq_envelope.seal(
                    content, sender="alice", recipient="bob",
                    recipient_kem_public=self.bob_kem.public_key,
                    sender_sig_secret_seed=self.alice_sig.secret_seed,
                )
                def check(payload):
                    relay_ok, why = pq_envelope.verify_send_envelope(
                        "alice", "bob", payload, self.alice_sig.public_key)
                    plain, ok, reason = pq_envelope.open_envelope(
                        payload, expected_recipient="bob",
                        recipient_kem_secret_seed=self.bob_kem.secret_seed,
                        sender_sig_public=self.alice_sig.public_key)
                    return relay_ok, why, plain, ok, reason

                self.assertEqual(check(env), (True, "ok", content, True, "ok"))
                for size in (15, 19, 21):
                    bad = dict(env, ciphertext=base64.b64encode(bytes(size)).decode())
                    self.assertEqual(check(bad), (
                        False, "invalid ciphertext length", None, False, "invalid ciphertext length"))

    def test_tampered_ciphertext_fails(self):
        env = pq_envelope.seal(
            b"hello",
            sender="alice",
            recipient="bob",
            recipient_kem_public=self.bob_kem.public_key,
            sender_sig_secret_seed=self.alice_sig.secret_seed,
        )
        raw = bytearray(__import__("base64").b64decode(env["ciphertext"]))
        raw[0] ^= 1
        env["ciphertext"] = __import__("base64").b64encode(raw).decode()
        # signature no longer matches transcript
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bob",
            recipient_kem_secret_seed=self.bob_kem.secret_seed,
            sender_sig_public=self.alice_sig.public_key,
        )
        self.assertFalse(ok)
        self.assertIn(reason, ("bad signature", "aead failed"))

    def test_wrong_recipient_rejected(self):
        env = pq_envelope.seal(
            b"hello",
            sender="alice",
            recipient="bob",
            recipient_kem_public=self.bob_kem.public_key,
            sender_sig_secret_seed=self.alice_sig.secret_seed,
        )
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="carol",
            recipient_kem_secret_seed=self.bob_kem.secret_seed,
            sender_sig_public=self.alice_sig.public_key,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "wrong recipient")

    def test_sender_key_substitution_fails(self):
        env = pq_envelope.seal(
            b"hello",
            sender="alice",
            recipient="bob",
            recipient_kem_public=self.bob_kem.public_key,
            sender_sig_secret_seed=self.alice_sig.secret_seed,
        )
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bob",
            recipient_kem_secret_seed=self.bob_kem.secret_seed,
            sender_sig_public=self.bob_sig.public_key,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "bad signature")

    def test_suite_downgrade_rejected(self):
        env = pq_envelope.seal(
            b"hello",
            sender="alice",
            recipient="bob",
            recipient_kem_public=self.bob_kem.public_key,
            sender_sig_secret_seed=self.alice_sig.secret_seed,
        )
        env["suite"] = "rsa"
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bob",
            recipient_kem_secret_seed=self.bob_kem.secret_seed,
            sender_sig_public=self.alice_sig.public_key,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "unsupported suite")

    def test_unexpected_field_rejected(self):
        env = pq_envelope.seal(
            b"hello",
            sender="alice",
            recipient="bob",
            recipient_kem_public=self.bob_kem.public_key,
            sender_sig_secret_seed=self.alice_sig.secret_seed,
        )
        env["scheme"] = "rsa"
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bob",
            recipient_kem_secret_seed=self.bob_kem.secret_seed,
            sender_sig_public=self.alice_sig.public_key,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "unexpected fields")

    def test_wrong_kem_secret_aead_fails(self):
        env = pq_envelope.seal(
            b"hello",
            sender="alice",
            recipient="bob",
            recipient_kem_public=self.bob_kem.public_key,
            sender_sig_secret_seed=self.alice_sig.secret_seed,
        )
        pt, ok, reason = pq_envelope.open_envelope(
            env,
            expected_recipient="bob",
            recipient_kem_secret_seed=self.alice_kem.secret_seed,
            sender_sig_public=self.alice_sig.public_key,
        )
        self.assertFalse(ok)
        self.assertIn(reason, ("aead failed", "decrypt failed"))


if __name__ == "__main__":
    unittest.main()
