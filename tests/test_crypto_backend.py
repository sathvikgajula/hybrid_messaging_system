"""Unit tests for the M03 PQ crypto backend (not wired to production messaging)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_backend import (
    AuthenticationFailed,
    SEALED_PQ_V1,
    UnsupportedSuite,
    aead,
    get_suite,
    kdf,
    kem,
    signatures,
)
from crypto_backend.exceptions import InvalidKeyMaterial


class TestSuites(unittest.TestCase):
    def test_default_suite(self):
        suite = get_suite(SEALED_PQ_V1.suite_id)
        self.assertEqual(suite.kem, "ML-KEM-768")
        self.assertEqual(suite.signature, "ML-DSA-65")
        self.assertEqual(suite.aead_nonce_bytes, 12)

    def test_unknown_suite_rejected(self):
        with self.assertRaises(UnsupportedSuite):
            get_suite("sealed-rsa-insecure")


class TestKem(unittest.TestCase):
    def test_encapsulate_order_shared_secret_first(self):
        # Documented cryptography API: encapsulate -> (shared_secret, ciphertext)
        pair = kem.generate_kem_keypair()
        enc = kem.encapsulate(pair.public_key)
        self.assertEqual(len(enc.shared_secret), SEALED_PQ_V1.kem_shared_secret_bytes)
        self.assertEqual(len(enc.ciphertext), SEALED_PQ_V1.kem_ciphertext_bytes)
        recovered = kem.decapsulate(pair.secret_seed, enc.ciphertext)
        self.assertEqual(recovered, enc.shared_secret)

    def test_wrong_public_key_length(self):
        with self.assertRaises(InvalidKeyMaterial):
            kem.encapsulate(b"\x00" * 32)

    def test_wrong_ciphertext_length(self):
        pair = kem.generate_kem_keypair()
        with self.assertRaises(InvalidKeyMaterial):
            kem.decapsulate(pair.secret_seed, b"\x00" * 16)

    def test_seed_roundtrip_public(self):
        pair = kem.generate_kem_keypair()
        self.assertEqual(kem.public_key_from_seed(pair.secret_seed), pair.public_key)


class TestSignatures(unittest.TestCase):
    def test_sign_verify_with_context(self):
        pair = signatures.generate_sig_keypair()
        msg = b"sealed identity bundle"
        ctx = b"identity-bundle"
        sig = signatures.sign(pair.secret_seed, msg, context=ctx)
        self.assertEqual(len(sig), SEALED_PQ_V1.sig_signature_bytes)
        signatures.verify(pair.public_key, sig, msg, context=ctx)
        self.assertFalse(
            signatures.verify_bool(pair.public_key, sig, msg, context=b"other")
        )
        self.assertFalse(
            signatures.verify_bool(pair.public_key, sig, b"tampered", context=ctx)
        )

    def test_modified_signature_rejected(self):
        pair = signatures.generate_sig_keypair()
        sig = bytearray(signatures.sign(pair.secret_seed, b"msg", context=b"c"))
        sig[0] ^= 0x01
        with self.assertRaises(AuthenticationFailed):
            signatures.verify(pair.public_key, bytes(sig), b"msg", context=b"c")


class TestAead(unittest.TestCase):
    def test_roundtrip_with_aad(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        ct = aead.encrypt(key, nonce, b"hello", aad=b"meta")
        self.assertEqual(aead.decrypt(key, nonce, ct, aad=b"meta"), b"hello")

    def test_bad_tag_or_aad(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        ct = bytearray(aead.encrypt(key, nonce, b"hello", aad=b"meta"))
        ct[-1] ^= 0x01
        with self.assertRaises(AuthenticationFailed):
            aead.decrypt(key, nonce, bytes(ct), aad=b"meta")
        ct2 = aead.encrypt(key, nonce, b"hello", aad=b"meta")
        with self.assertRaises(AuthenticationFailed):
            aead.decrypt(key, nonce, ct2, aad=b"wrong")

    def test_rejects_16_byte_nonce(self):
        with self.assertRaises(InvalidKeyMaterial):
            aead.encrypt(os.urandom(32), os.urandom(16), b"x")


class TestKdf(unittest.TestCase):
    def test_context_binding_changes_output(self):
        ss = os.urandom(32)
        a = kdf.derive_key(ss, info=b"sealed|a")
        b = kdf.derive_key(ss, info=b"sealed|b")
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, b)

    def test_empty_info_rejected(self):
        with self.assertRaises(InvalidKeyMaterial):
            kdf.derive_key(os.urandom(32), info=b"")

    def test_message_key_info_stable(self):
        info = kdf.message_key_info(
            suite_id="sealed-pq-v1",
            protocol_version=1,
            sender="alice",
            recipient="bob",
        )
        self.assertEqual(
            info,
            b"sealed|sealed-pq-v1|v1|chat-message|alice|bob",
        )


class TestHybridComposeSmoke(unittest.TestCase):
    """Smoke: KEM -> HKDF -> AEAD -> ML-DSA over a transcript (not the final M04 protocol)."""

    def test_compose(self):
        recipient = kem.generate_kem_keypair()
        sender_sig = signatures.generate_sig_keypair()
        enc = kem.encapsulate(recipient.public_key)
        info = kdf.message_key_info(
            suite_id=SEALED_PQ_V1.suite_id,
            protocol_version=1,
            sender="alice",
            recipient="bob",
        )
        key = kdf.derive_key(enc.shared_secret, info=info)
        nonce = os.urandom(12)
        body = aead.encrypt(key, nonce, b'{"text":"hi"}', aad=b"sealed-pq-v1")
        transcript = b"|".join(
            [b"sealed-pq-v1", enc.ciphertext, nonce, body, b"alice", b"bob"]
        )
        sig = signatures.sign(sender_sig.secret_seed, transcript, context=b"chat-message")
        # receive
        ss2 = kem.decapsulate(recipient.secret_seed, enc.ciphertext)
        key2 = kdf.derive_key(ss2, info=info)
        self.assertEqual(aead.decrypt(key2, nonce, body, aad=b"sealed-pq-v1"), b'{"text":"hi"}')
        signatures.verify(sender_sig.public_key, sig, transcript, context=b"chat-message")


if __name__ == "__main__":
    unittest.main()
