"""Independent Python oracle for the CTest-only OpenSSL fixture (no V1 messaging)."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from crypto_backend import AuthenticationFailed, SEALED_PQ_V1, aead, kdf, kem, signatures


class ProfileInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kem = kem.generate_kem_keypair()
        cls.signer = signatures.generate_sig_keypair()
        cls.message = b"cross-runtime\0signature"
        cls.sig = signatures.sign(cls.signer.secret_seed, cls.message, context=b"sealed-test-only")
        cls.public_data = cls.kem.public_key + cls.signer.public_key + cls.sig

    def bridge(self, data):
        return subprocess.run([fixture], input=data, capture_output=True, timeout=10)

    def test_native_encapsulation_kdf_and_authenticated_ciphertext(self):
        result = self.bridge(self.public_data)
        self.assertEqual(result.returncode, 0, result.stderr)
        cut = SEALED_PQ_V1.kem_ciphertext_bytes
        plain, aad = b"test\0bytes", b"fixture-aad"
        self.assertEqual(len(result.stdout), cut + 12 + len(plain) + SEALED_PQ_V1.aead_tag_bytes)
        encapsulation, nonce, sealed = result.stdout[:cut], result.stdout[cut:cut+12], result.stdout[cut+12:]
        shared = kem.decapsulate(self.kem.secret_seed, encapsulation)
        key = kdf.derive_key(shared, info=b"sealed-test-only/kdf")
        self.assertEqual(aead.decrypt(key, nonce, sealed, aad=aad), plain)
        with self.assertRaises(AuthenticationFailed):
            aead.decrypt(key, nonce, sealed, aad=b"other")

    def test_native_keys_python_encapsulates_and_verifies(self):
        with subprocess.Popen([fixture, "reverse"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                kem_pk = proc.stdout.read(1184)
                verify_pk = proc.stdout.read(1952)
                sig = proc.stdout.read(3309)
                signatures.verify(verify_pk, sig, self.message, context=b"sealed-test-only")
                encaps = kem.encapsulate(kem_pk)
                key = kdf.derive_key(encaps.shared_secret, info=b"sealed-test-only/kdf")
                nonce = os.urandom(12)
                encrypted = aead.encrypt(key, nonce, b"test\0bytes", aad=b"fixture-aad")
                out, err = proc.communicate(encaps.ciphertext + nonce + encrypted, timeout=10)
                self.assertEqual(proc.returncode, 0, err)
                self.assertEqual(out, b"")
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_signature_context_and_integrity(self):
        wrong_context = signatures.sign(self.signer.secret_seed, self.message, context=b"other")
        wrong_message = signatures.sign(self.signer.secret_seed, b"other", context=b"sealed-test-only")
        for signature in (wrong_context, wrong_message, bytes(len(self.sig))):
            result = self.bridge(self.kem.public_key + self.signer.public_key + signature)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"signature rejected", result.stderr)
            self.assertEqual(result.stdout, b"")

    def test_fixture_refuses_incomplete_and_trailing_input(self):
        for data in (b"", self.public_data[:-1], self.public_data + b"\0"):
            result = self.bridge(data)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")

    def test_unavailable_provider_does_not_fall_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "openssl.cnf"
            config.write_text(
                "openssl_conf = init\n[init]\nalg_section = props\n"
                "[props]\ndefault_properties = provider=sealed_missing_test_provider\n",
                encoding="ascii",
            )
            result = subprocess.run([probe], env={**os.environ, "OPENSSL_CONF": str(config)},
                                    capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Native profile unavailable", result.stderr)
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    fixture, probe = sys.argv[1:]
    unittest.main(argv=[sys.argv[0]], verbosity=2)
