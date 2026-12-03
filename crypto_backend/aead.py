"""AES-256-GCM for new PQ envelopes (96-bit nonces, 128-bit tags)."""
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .exceptions import AuthenticationFailed, InvalidKeyMaterial
from .suites import SEALED_PQ_V1, get_suite


def encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    suite_id: str = SEALED_PQ_V1.suite_id,
) -> bytes:
    """Return ciphertext||tag (cryptography AESGCM layout)."""
    suite = get_suite(suite_id)
    if len(key) != suite.aead_key_bytes:
        raise InvalidKeyMaterial("AES-GCM key must be 32 bytes")
    if len(nonce) != suite.aead_nonce_bytes:
        raise InvalidKeyMaterial(f"AES-GCM nonce must be {suite.aead_nonce_bytes} bytes")
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    *,
    aad: bytes = b"",
    suite_id: str = SEALED_PQ_V1.suite_id,
) -> bytes:
    suite = get_suite(suite_id)
    if len(key) != suite.aead_key_bytes:
        raise InvalidKeyMaterial("AES-GCM key must be 32 bytes")
    if len(nonce) != suite.aead_nonce_bytes:
        raise InvalidKeyMaterial(f"AES-GCM nonce must be {suite.aead_nonce_bytes} bytes")
    if len(ciphertext_and_tag) < suite.aead_tag_bytes:
        raise AuthenticationFailed("ciphertext too short")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag as e:
        raise AuthenticationFailed("AEAD authentication failed") from e
