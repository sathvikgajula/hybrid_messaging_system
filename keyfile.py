"""Passphrase-encrypted local key files (AES-256-GCM + PBKDF2)."""
import json
import os
import getpass
import base64
import tempfile
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

from aes_utils import AES_KEY_LEN

KDF_ITERATIONS = 200_000
# Reject malicious keyfiles that request absurd work factors before deriving.
MIN_KDF_ITERATIONS = 100_000
MAX_KDF_ITERATIONS = 5_000_000
ENV_PASSPHRASE = "HYBRID_PASSPHRASE"


def prompt_passphrase(confirm=False):
    env = os.environ.get(ENV_PASSPHRASE)
    if env:
        return env
    pw = getpass.getpass("Keyfile passphrase: ")
    if confirm:
        pw2 = getpass.getpass("Confirm passphrase: ")
        if pw != pw2:
            raise SystemExit("Passphrases do not match.")
    if not pw:
        raise SystemExit("Passphrase cannot be empty.")
    return pw


def _validate_iterations(iterations):
    try:
        iterations = int(iterations)
    except (TypeError, ValueError) as e:
        raise ValueError("Invalid KDF iteration count") from e
    if not (MIN_KDF_ITERATIONS <= iterations <= MAX_KDF_ITERATIONS):
        raise ValueError(
            f"KDF iterations must be between {MIN_KDF_ITERATIONS} and {MAX_KDF_ITERATIONS}"
        )
    return iterations


def _derive_key(passphrase, salt, iterations=KDF_ITERATIONS):
    iterations = _validate_iterations(iterations)
    return PBKDF2(passphrase, salt, dkLen=AES_KEY_LEN, count=iterations, hmac_hash_module=SHA256)


def _atomic_write_json(path, blob):
    """Write JSON via temp file + fsync + os.replace to avoid truncated keyfiles."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".keyfile-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(blob, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        # Best-effort directory fsync for durability on crash after rename.
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def save_keyfile(path, username, keys, passphrase, state=None, *, session=None):
    """Encrypt and write keyfile.

    If ``session`` is ``{"key": bytes, "salt": bytes, "iterations": int}`` from a
    prior unlock, PBKDF2 is skipped (COR-09). Passphrase path still derives.
    """
    if session and session.get("key") and session.get("salt"):
        key = session["key"]
        salt = session["salt"]
        iterations = int(session.get("iterations") or KDF_ITERATIONS)
    else:
        salt = get_random_bytes(16)
        iterations = KDF_ITERATIONS
        key = _derive_key(passphrase, salt, iterations=iterations)
    nonce = get_random_bytes(16)
    plaintext = json.dumps({
        'username': username,
        'keys': keys,
        'state': state or {},
    }).encode()
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    blob = {
        "version": 1,
        "kdf": "pbkdf2-sha256",
        "iterations": iterations,
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ct + tag).decode(),
    }
    _atomic_write_json(path, blob)
    return {"key": key, "salt": salt, "iterations": iterations}


def _decrypt_blob(data, passphrase):
    salt = base64.b64decode(data["salt"])
    nonce = base64.b64decode(data["nonce"])
    raw = base64.b64decode(data["ciphertext"])
    if len(raw) < 16:
        raise ValueError("Ciphertext too short")
    ct, tag = raw[:-16], raw[-16:]
    iterations = _validate_iterations(data.get("iterations", KDF_ITERATIONS))
    key = _derive_key(passphrase, salt, iterations=iterations)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ct, tag)
    inner = json.loads(plaintext.decode())
    return inner, {"key": key, "salt": salt, "iterations": iterations}


def load_keyfile(path, passphrase, require_encrypted=False):
    with open(path, 'r') as f:
        data = json.load(f)

    if data.get("kdf") == "pbkdf2-sha256":
        inner, session = _decrypt_blob(data, passphrase)
        return (
            inner["username"],
            inner["keys"],
            True,
            inner.get("state") or {},
            session,
        )

    if require_encrypted:
        raise ValueError("Keyfile is not encrypted")

    if "username" in data and "keys" in data:
        return data["username"], data["keys"], False, data.get("state") or {}, None

    raise ValueError("Unrecognized keyfile format.")
