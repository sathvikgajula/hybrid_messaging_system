"""Context-bound HKDF-SHA-384 for PQ key schedules."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .exceptions import InvalidKeyMaterial
from .suites import SEALED_PQ_V1, get_suite


def derive_key(
    shared_secret: bytes,
    *,
    info: bytes,
    length: int | None = None,
    salt: bytes | None = None,
    suite_id: str = SEALED_PQ_V1.suite_id,
) -> bytes:
    """Derive key material with HKDF-SHA-384.

    ``info`` must bind protocol version, suite, purpose, and relevant identities
    at the call site (domain separation).
    """
    suite = get_suite(suite_id)
    if suite.kdf != "HKDF-SHA-384":
        raise InvalidKeyMaterial(f"unsupported KDF {suite.kdf}")
    if not shared_secret:
        raise InvalidKeyMaterial("empty IKM")
    if not info:
        raise InvalidKeyMaterial("HKDF info (context) must be non-empty")
    out_len = suite.aead_key_bytes if length is None else int(length)
    if out_len < 1 or out_len > 255 * 48:
        raise InvalidKeyMaterial("invalid HKDF length")
    return HKDF(
        algorithm=hashes.SHA384(),
        length=out_len,
        salt=salt,
        info=info,
    ).derive(shared_secret)


def message_key_info(
    *,
    suite_id: str,
    protocol_version: int,
    sender: str,
    recipient: str,
    purpose: str = "chat-message",
) -> bytes:
    """Canonical HKDF info label for direct-message key derivation (M04 preview)."""
    return (
        f"sealed|{suite_id}|v{protocol_version}|{purpose}|{sender}|{recipient}"
    ).encode("utf-8")
