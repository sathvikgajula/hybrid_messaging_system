"""Versioned cryptographic suite allowlist.

Crypto-agility here means maintainable suite definitions — not user-selected
arbitrary algorithms. Unknown suite IDs must be rejected (fail closed).
"""
from dataclasses import dataclass

from .exceptions import UnsupportedSuite


@dataclass(frozen=True)
class Suite:
    suite_id: str
    protocol_version: int
    kem: str
    signature: str
    aead: str
    kdf: str
    kem_public_bytes: int
    kem_secret_seed_bytes: int
    kem_ciphertext_bytes: int
    kem_shared_secret_bytes: int
    sig_public_bytes: int
    sig_secret_seed_bytes: int
    sig_signature_bytes: int
    aead_key_bytes: int
    aead_nonce_bytes: int
    aead_tag_bytes: int
    kdf_hash: str


SEALED_PQ_V1 = Suite(
    suite_id="sealed-pq-v1",
    protocol_version=1,
    kem="ML-KEM-768",
    signature="ML-DSA-65",
    aead="AES-256-GCM",
    kdf="HKDF-SHA-384",
    kem_public_bytes=1184,
    kem_secret_seed_bytes=64,
    kem_ciphertext_bytes=1088,
    kem_shared_secret_bytes=32,
    sig_public_bytes=1952,
    sig_secret_seed_bytes=32,
    sig_signature_bytes=3309,
    aead_key_bytes=32,
    aead_nonce_bytes=12,  # 96-bit nonces for new envelopes
    aead_tag_bytes=16,
    kdf_hash="SHA384",
)

SUITES = {
    SEALED_PQ_V1.suite_id: SEALED_PQ_V1,
}

DEFAULT_SUITE_ID = SEALED_PQ_V1.suite_id


def get_suite(suite_id: str) -> Suite:
    suite = SUITES.get(suite_id)
    if suite is None:
        raise UnsupportedSuite(f"Unsupported suite: {suite_id!r}")
    return suite
