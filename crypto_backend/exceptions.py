"""Backend-specific errors. Avoid distinguishable crypto oracles in higher layers."""


class CryptoBackendError(Exception):
    """Base error for the Sealed crypto backend."""


class UnsupportedSuite(CryptoBackendError):
    """Suite id is not on the allowlist."""


class InvalidKeyMaterial(CryptoBackendError):
    """Key bytes have wrong length or encoding."""


class AuthenticationFailed(CryptoBackendError):
    """Signature or AEAD authentication failed."""
