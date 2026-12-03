"""ML-DSA signature operations via pyca cryptography."""
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from .exceptions import AuthenticationFailed, CryptoBackendError, InvalidKeyMaterial
from .suites import SEALED_PQ_V1, get_suite


@dataclass(frozen=True)
class SigKeyPair:
    public_key: bytes
    secret_seed: bytes


def _mldsa65():
    return mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey


def generate_sig_keypair(suite_id: str = SEALED_PQ_V1.suite_id) -> SigKeyPair:
    suite = get_suite(suite_id)
    if suite.signature != "ML-DSA-65":
        raise CryptoBackendError(f"Signature {suite.signature} not implemented")
    try:
        Priv, _Pub = _mldsa65()
        priv = Priv.generate()
    except UnsupportedAlgorithm as e:
        raise CryptoBackendError("ML-DSA-65 unavailable in this cryptography backend") from e
    seed = priv.private_bytes_raw()
    pub = priv.public_key().public_bytes_raw()
    if len(seed) != suite.sig_secret_seed_bytes or len(pub) != suite.sig_public_bytes:
        raise CryptoBackendError("Unexpected ML-DSA key sizes from backend")
    return SigKeyPair(public_key=pub, secret_seed=seed)


def sign(
    secret_seed: bytes,
    message: bytes,
    *,
    context: bytes = b"",
    suite_id: str = SEALED_PQ_V1.suite_id,
) -> bytes:
    suite = get_suite(suite_id)
    if len(secret_seed) != suite.sig_secret_seed_bytes:
        raise InvalidKeyMaterial("bad ML-DSA seed length")
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    if len(context) > 255:
        raise ValueError("ML-DSA context must be at most 255 bytes")
    try:
        Priv, _Pub = _mldsa65()
        priv = Priv.from_seed_bytes(secret_seed)
        signature = priv.sign(bytes(message), context if context else None)
    except UnsupportedAlgorithm as e:
        raise CryptoBackendError("ML-DSA-65 unavailable in this cryptography backend") from e
    except ValueError as e:
        raise InvalidKeyMaterial(str(e)) from e
    if len(signature) != suite.sig_signature_bytes:
        raise CryptoBackendError("Unexpected ML-DSA signature size from backend")
    return signature


def verify(
    public_key: bytes,
    signature: bytes,
    message: bytes,
    *,
    context: bytes = b"",
    suite_id: str = SEALED_PQ_V1.suite_id,
) -> None:
    """Verify signature or raise AuthenticationFailed."""
    suite = get_suite(suite_id)
    if len(public_key) != suite.sig_public_bytes:
        raise InvalidKeyMaterial("bad ML-DSA public key length")
    if len(signature) != suite.sig_signature_bytes:
        raise AuthenticationFailed("bad signature length")
    if len(context) > 255:
        raise ValueError("ML-DSA context must be at most 255 bytes")
    try:
        _Priv, Pub = _mldsa65()
        pub = Pub.from_public_bytes(public_key)
        pub.verify(signature, bytes(message), context if context else None)
    except UnsupportedAlgorithm as e:
        raise CryptoBackendError("ML-DSA-65 unavailable in this cryptography backend") from e
    except InvalidSignature as e:
        raise AuthenticationFailed("invalid signature") from e
    except ValueError as e:
        raise InvalidKeyMaterial(str(e)) from e


def verify_bool(
    public_key: bytes,
    signature: bytes,
    message: bytes,
    *,
    context: bytes = b"",
    suite_id: str = SEALED_PQ_V1.suite_id,
) -> bool:
    try:
        verify(public_key, signature, message, context=context, suite_id=suite_id)
        return True
    except (AuthenticationFailed, InvalidKeyMaterial, CryptoBackendError):
        return False
