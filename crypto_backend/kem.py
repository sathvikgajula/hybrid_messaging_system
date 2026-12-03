"""ML-KEM operations via pyca cryptography.

IMPORTANT: ``PublicKey.encapsulate()`` returns ``(shared_secret, ciphertext)``.
Callers must not treat the ciphertext as a key.
"""
from dataclasses import dataclass

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mlkem

from .exceptions import CryptoBackendError, InvalidKeyMaterial
from .suites import SEALED_PQ_V1, Suite, get_suite


@dataclass(frozen=True)
class KemKeyPair:
    public_key: bytes
    secret_seed: bytes


@dataclass(frozen=True)
class Encapsulation:
    shared_secret: bytes
    ciphertext: bytes


def _mlkem768():
    return mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey


def generate_kem_keypair(suite_id: str = SEALED_PQ_V1.suite_id) -> KemKeyPair:
    suite = get_suite(suite_id)
    if suite.kem != "ML-KEM-768":
        raise CryptoBackendError(f"KEM {suite.kem} not implemented")
    try:
        Priv, _Pub = _mlkem768()
        priv = Priv.generate()
    except UnsupportedAlgorithm as e:
        raise CryptoBackendError("ML-KEM-768 unavailable in this cryptography backend") from e
    seed = priv.private_bytes_raw()
    pub = priv.public_key().public_bytes_raw()
    if len(seed) != suite.kem_secret_seed_bytes or len(pub) != suite.kem_public_bytes:
        raise CryptoBackendError("Unexpected ML-KEM key sizes from backend")
    return KemKeyPair(public_key=pub, secret_seed=seed)


def encapsulate(public_key: bytes, suite_id: str = SEALED_PQ_V1.suite_id) -> Encapsulation:
    suite = get_suite(suite_id)
    if len(public_key) != suite.kem_public_bytes:
        raise InvalidKeyMaterial(
            f"ML-KEM public key must be {suite.kem_public_bytes} bytes, got {len(public_key)}"
        )
    try:
        _Priv, Pub = _mlkem768()
        pub = Pub.from_public_bytes(public_key)
        shared_secret, ciphertext = pub.encapsulate()
    except UnsupportedAlgorithm as e:
        raise CryptoBackendError("ML-KEM-768 unavailable in this cryptography backend") from e
    except ValueError as e:
        raise InvalidKeyMaterial(str(e)) from e
    if (
        len(shared_secret) != suite.kem_shared_secret_bytes
        or len(ciphertext) != suite.kem_ciphertext_bytes
    ):
        raise CryptoBackendError("Unexpected encapsulation sizes from backend")
    return Encapsulation(shared_secret=shared_secret, ciphertext=ciphertext)


def decapsulate(
    secret_seed: bytes,
    ciphertext: bytes,
    suite_id: str = SEALED_PQ_V1.suite_id,
) -> bytes:
    """Decapsulate. Invalid same-length ciphertexts may yield a pseudorandom
    shared secret (ML-KEM implicit rejection). Higher layers must authenticate.
    """
    suite = get_suite(suite_id)
    if len(secret_seed) != suite.kem_secret_seed_bytes:
        raise InvalidKeyMaterial(
            f"ML-KEM secret seed must be {suite.kem_secret_seed_bytes} bytes"
        )
    if len(ciphertext) != suite.kem_ciphertext_bytes:
        raise InvalidKeyMaterial(
            f"ML-KEM ciphertext must be {suite.kem_ciphertext_bytes} bytes"
        )
    try:
        Priv, _Pub = _mlkem768()
        priv = Priv.from_seed_bytes(secret_seed)
        shared = priv.decapsulate(ciphertext)
    except UnsupportedAlgorithm as e:
        raise CryptoBackendError("ML-KEM-768 unavailable in this cryptography backend") from e
    except ValueError as e:
        raise InvalidKeyMaterial(str(e)) from e
    if len(shared) != suite.kem_shared_secret_bytes:
        raise CryptoBackendError("Unexpected shared secret size from backend")
    return shared


def public_key_from_seed(secret_seed: bytes, suite: Suite = SEALED_PQ_V1) -> bytes:
    if len(secret_seed) != suite.kem_secret_seed_bytes:
        raise InvalidKeyMaterial("bad KEM seed length")
    Priv, _Pub = _mlkem768()
    return Priv.from_seed_bytes(secret_seed).public_key().public_bytes_raw()
