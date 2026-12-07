# server.py — untrusted ciphertext relay. Never handles private keys or plaintext.
import hashlib
import hmac
import json
import os
import re
import threading
import time
import base64
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from pydantic import BaseModel, Field, ValidationError

import database
import protocol
import pq_auth
import pq_envelope
import pq_identity
import pq_rotate
import xftp


# JSON POSTs are capped at envelope budget + small wrapper overhead. This is an
# application-layer stream cap after ASGI has accepted the connection — not a
# reverse-proxy / uvicorn pre-buffer limit (see docs/ARCHITECTURE.md).
MAX_JSON_REQUEST_BYTES = protocol.MAX_ENVELOPE_BYTES + 64 * 1024


async def _read_body_capped(request: Request, max_bytes: int) -> bytes:
    """Stream request body; reject when wire bytes exceed max_bytes (413)."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError as e:
            raise HTTPException(status_code=400, detail="invalid content-length") from e
        if declared < 0:
            raise HTTPException(status_code=400, detail="invalid content-length")
        if declared > max_bytes:
            raise HTTPException(status_code=413, detail="Request body too large")
    pieces = []
    total = 0
    async for piece in request.stream():
        total += len(piece)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="Request body too large")
        pieces.append(piece)
    return b"".join(pieces)


async def _strict_json_object(request: Request) -> dict:
    """Parse request JSON with duplicate-key rejection (COR-01 / COR-05)."""
    try:
        raw = await _read_body_capped(request, MAX_JSON_REQUEST_BYTES)
        body = protocol.strict_json_loads(raw)
    except HTTPException:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=f"invalid json: {e}") from e
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="invalid json object")
    return body


def _model_from_strict(model_cls, body: dict):
    try:
        return model_cls.model_validate(body, strict=True)
    except ValidationError as e:
        # A missing-field error can otherwise reflect the entire request.
        raise HTTPException(status_code=422, detail="Invalid request fields") from e


def _canon_path(path):
    return os.path.realpath(os.path.abspath(os.path.expanduser(path)))


def _paths_conflict(a, b):
    """True if paths are equal or one nests inside the other."""
    try:
        ra, rb = _canon_path(a), _canon_path(b)
    except OSError:
        return False
    if ra == rb:
        return True
    prefix = ra + os.sep
    return rb.startswith(prefix) or ra.startswith(rb + os.sep)


def _default_prod_db():
    return _canon_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "messenger.db"))


def _default_prod_xftp():
    return _canon_path(os.path.join(os.path.expanduser("~"), ".sealed_relay", "xftp"))


def assert_safe_bind():
    """Educational / classical-allow startup isolation (COR-08 / COR-18).

    Production must not start with classical messaging enabled. Educational
    relays must use an explicit ``SEALED_EDU_ROOT`` with resolved DB/XFTP paths
    that do not collide with production storage. Substring matching alone is
    not accepted. Does not delete or relocate existing data.

    Limitation: an administrator-configured reverse proxy can still expose a
    loopback listener; this guard prevents accidental production activation,
    not a malicious host admin.
    """
    edu = os.environ.get("SEALED_EDUCATIONAL_RELAY", "").strip() == "1"
    messaging = os.environ.get("SEALED_ALLOW_CLASSICAL_MESSAGING", "").strip() == "1"
    register = os.environ.get("SEALED_ALLOW_CLASSICAL_REGISTER", "").strip() == "1"
    if messaging and not edu:
        raise SystemExit(
            "Refusing start: SEALED_ALLOW_CLASSICAL_MESSAGING=1 requires "
            "SEALED_EDUCATIONAL_RELAY=1 and SEALED_EDU_ROOT with dedicated storage."
        )
    if not edu:
        return
    edu_root = (os.environ.get("SEALED_EDU_ROOT") or "").strip()
    if not edu_root:
        raise SystemExit(
            "Educational relay requires SEALED_EDU_ROOT pointing at a dedicated "
            "directory (marker .sealed-educational will be ensured there)."
        )
    # Resolve/validate configuration before creating markers or databases.
    try:
        edu_root_r = _canon_path(edu_root)
    except OSError as e:
        raise SystemExit(f"Educational SEALED_EDU_ROOT unusable: {e}") from e

    db = (os.environ.get("SEALED_DB") or "").strip() or os.path.join(
        edu_root_r, "messenger.edu.db"
    )
    xftp_dir = (os.environ.get("SEALED_XFTP_DIR") or "").strip() or os.path.join(
        edu_root_r, "xftp"
    )
    try:
        # Canonize without creating storage yet (parent may be absent).
        db_parent = os.path.dirname(os.path.abspath(db)) or "."
        db_r = os.path.join(_canon_path(db_parent), os.path.basename(db))
        xftp_abs = os.path.abspath(xftp_dir)
        xftp_parent = os.path.dirname(xftp_abs) or "."
        if os.path.exists(xftp_abs):
            xftp_r = _canon_path(xftp_abs)
        else:
            xftp_r = os.path.join(_canon_path(xftp_parent), os.path.basename(xftp_abs))
    except OSError as e:
        raise SystemExit(f"Educational storage paths unusable: {e}") from e

    if not db_r.startswith(edu_root_r + os.sep):
        raise SystemExit(
            "Educational SEALED_DB must resolve under SEALED_EDU_ROOT "
            f"({edu_root_r})."
        )
    if not xftp_r.startswith(edu_root_r + os.sep) and xftp_r != edu_root_r:
        raise SystemExit(
            "Educational SEALED_XFTP_DIR must resolve under SEALED_EDU_ROOT "
            f"({edu_root_r})."
        )

    prod_db = _default_prod_db()
    prod_xftp = _default_prod_xftp()
    # Also refuse overlap with currently configured production-looking env if set
    # outside edu root (e.g. operator mistake leaving SEALED_DB=messenger.db).
    if _paths_conflict(db_r, prod_db) or db_r == prod_db:
        raise SystemExit(
            "Educational SEALED_DB collides with production database path; "
            "refuse to reuse operational storage."
        )
    if _paths_conflict(xftp_r, prod_xftp):
        raise SystemExit(
            "Educational SEALED_XFTP_DIR collides with production XFTP storage; "
            "refuse to reuse operational storage."
        )

    bind = (os.environ.get("SEALED_BIND") or "127.0.0.1").strip()
    if bind not in ("127.0.0.1", "::1", "localhost"):
        raise SystemExit(
            "Educational relay must bind loopback only "
            "(SEALED_BIND=127.0.0.1). Reverse proxies can still expose it — "
            "do not publish educational relays."
        )

    # Only after validation: create roots, marker, and approved database.
    try:
        os.makedirs(edu_root_r, exist_ok=True)
        os.makedirs(os.path.dirname(db_r) or ".", exist_ok=True)
        os.makedirs(xftp_r, exist_ok=True)
        db_r = _canon_path(db_r)
        xftp_r = _canon_path(xftp_r)
    except OSError as e:
        raise SystemExit(f"Educational storage paths unusable: {e}") from e
    marker = os.path.join(edu_root_r, ".sealed-educational")
    if not os.path.exists(marker):
        try:
            with open(marker, "w") as f:
                f.write("sealed-educational-relay\n")
        except OSError as e:
            raise SystemExit(f"Cannot write educational marker: {e}") from e

    # Publish resolved paths so database/xftp modules see the same roots.
    os.environ["SEALED_DB"] = db_r
    os.environ["SEALED_XFTP_DIR"] = xftp_r
    database.configure(db_r)

    note = (
        "EDUCATIONAL RELAY — not for production accounts or public exposure. "
        f"root={edu_root_r}"
    )
    if messaging or register:
        note += " Classical register/messaging allows are active."
    print(note, flush=True)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    # Direct ASGI servers (uvicorn app:app) also enforce the guard.
    assert_safe_bind()
    yield


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan)
MAX_ENVELOPE_BYTES = protocol.MAX_ENVELOPE_BYTES
MAX_INBOX_MESSAGES = 400
MAX_INBOX_BYTES = 8 * protocol.MAX_ENVELOPE_BYTES
WS_MAX_BYTES = protocol.MAX_ENVELOPE_BYTES
TURN_TTL_SECONDS = 6 * 3600
# PQ wire budgets (measured ML-DSA-65 / ML-KEM-768 + margin). Classical RSA
# signatures are much smaller; shared caps must still admit PQ material.
MAX_AUTH_SIGNATURE_B64 = 8192  # ML-DSA-65 sig ≈ 4412 b64 chars
MAX_AUTH_NONCE_CHARS = 128
MAX_IDENTITY_BUNDLE_JSON = 32768  # measured PQ bundle ≈ 8.7 KiB
MAX_PUBLIC_KEYS_JSON = MAX_IDENTITY_BUNDLE_JSON
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_nonce_lock = threading.Lock()
_seen_nonces = {}
_rate_lock = threading.Lock()
_rate_hits = {}
_rate_timestamp_total = 0  # maintained under _rate_lock; avoid full scans on insert


def _client_ip(request: Request):
    if os.environ.get("SEALED_TRUST_PROXY") == "1":
        forwarded = request.headers.get("x-forwarded-for", "")
        hops = [h.strip()[:64] for h in forwarded.split(",") if h.strip()]
        if hops:
            return hops[-1]
        real = (request.headers.get("x-real-ip") or "").strip()
        if real:
            return real[:64]
    if request.client and request.client.host:
        return request.client.host
    return "0.0.0.0"


# Injectable monotonic clock for rate-limit tests (production: time.monotonic).
_rate_time = time.monotonic
MAX_RATE_KEYS = 10_000
MAX_RATE_TIMESTAMPS = 200_000  # hard bound on stored hit samples across all keys


def reset_rate_limits():
    """Clear process-local limiter state (tests only)."""
    global _rate_timestamp_total
    with _rate_lock:
        _rate_hits.clear()
        _rate_timestamp_total = 0


def _rate_bucket_expired(bucket, now):
    window = float(bucket.get("window") or 0)
    hits = bucket.get("hits") or []
    if window <= 0:
        return True
    return (not hits) or all(now - t >= window for t in hits)


def _rate_prune_locked(now):
    """Drop only fully expired buckets; never erase active counters for churn."""
    global _rate_timestamp_total
    stale = [k for k, b in _rate_hits.items() if _rate_bucket_expired(b, now)]
    for k in stale[: max(1, len(stale) // 2 or 1)]:
        bucket = _rate_hits.pop(k, None)
        if bucket:
            _rate_timestamp_total -= len(bucket.get("hits") or [])
    if _rate_timestamp_total < 0:
        _rate_timestamp_total = 0


def _rate_timestamp_count_locked():
    return int(_rate_timestamp_total)


def _rate_ok(key, limit, window_s):
    """Single-process IP/key rate limiter. Not shared across workers.

    Each bucket stores its own window so mixed endpoint policies do not
    prematurely expire longer-lived counters during short-window cleanup.

    Global timestamp budget is enforced on every insertion (new and existing
    buckets). Deployment assumption: one uvicorn worker owns this in-memory
    state. Multi-worker deployments need an external shared limiter.
    SEALED_TRUST_PROXY=1 trusts X-Forwarded-For / X-Real-IP — only enable
    behind a correctly configured reverse proxy.
    """
    global _rate_timestamp_total
    now = float(_rate_time())
    window_s = float(window_s)
    with _rate_lock:
        bucket = _rate_hits.get(key)
        if bucket is None:
            if (
                len(_rate_hits) >= MAX_RATE_KEYS
                or _rate_timestamp_total >= MAX_RATE_TIMESTAMPS
            ):
                _rate_prune_locked(now)
                if (
                    len(_rate_hits) >= MAX_RATE_KEYS
                    or _rate_timestamp_total >= MAX_RATE_TIMESTAMPS
                ):
                    return False
            bucket = {"window": window_s, "hits": []}
            _rate_hits[key] = bucket
        # Keep the stricter (longer) window if the same key is reused with different policies.
        bucket["window"] = max(float(bucket.get("window") or 0), window_s)
        win = float(bucket["window"])
        hits = bucket["hits"]
        before = len(hits)
        hits[:] = [t for t in hits if now - t < win]
        _rate_timestamp_total -= before - len(hits)
        if _rate_timestamp_total < 0:
            _rate_timestamp_total = 0
        if len(hits) >= limit:
            return False
        if _rate_timestamp_total >= MAX_RATE_TIMESTAMPS:
            _rate_prune_locked(now)
            if _rate_timestamp_total >= MAX_RATE_TIMESTAMPS:
                return False
        hits.append(now)
        _rate_timestamp_total += 1
        return True


def _fresh_nonce(nonce):
    """In-memory short-lived auth replay cache (process-local)."""
    if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128):
        return False
    now = int(time.time())
    with _nonce_lock:
        expired = [n for n, exp in _seen_nonces.items() if exp < now]
        for n in expired:
            del _seen_nonces[n]
        if nonce in _seen_nonces:
            return False
        _seen_nonces[nonce] = now + protocol.AUTH_WINDOW_SECONDS
        return True


def _turn_credentials(secret):
    expiry = str(int(time.time()) + TURN_TTL_SECONDS)
    digest = hmac.new(secret.encode("utf-8"), expiry.encode("utf-8"), hashlib.sha1).digest()
    return expiry, base64.b64encode(digest).decode("ascii")


def ice_servers():
    host = (os.environ.get("SEALED_TURN_HOST") or "").strip()
    secret = os.environ.get("SEALED_TURN_SECRET") or ""
    if not host or not _HOST_RE.fullmatch(host):
        return []
    servers = [{"urls": "stun:" + host + ":3478"}]
    if secret:
        user, cred = _turn_credentials(secret)
        servers.append({
            "urls": "turn:" + host + ":3478?transport=udp",
            "username": user,
            "credential": cred,
        })
        servers.append({
            "urls": "turn:" + host + ":3478?transport=tcp",
            "username": user,
            "credential": cred,
        })
    return servers


def _pq_sig_public(keys):
    try:
        return base64.b64decode(keys["sig_public"], validate=True)
    except Exception as e:
        raise HTTPException(status_code=500, detail="Stored PQ identity is corrupt") from e


def _verify_relay_auth(
    username, timestamp, nonce, signature, keys, purpose, params=None
):
    """Authenticate by stored identity type. No cross-suite silent downgrade."""
    if pq_auth.is_pq_public_keys(keys):
        return pq_auth.verify_auth(
            username,
            timestamp,
            nonce,
            signature,
            _pq_sig_public(keys),
            purpose=purpose,
            params=params,
        )
    if not isinstance(keys, dict) or "rsa" not in keys:
        return False
    return protocol.verify_inbox_auth(
        username,
        timestamp,
        nonce,
        signature,
        keys["rsa"],
        purpose=purpose,
        params=params,
    )


def _auth_params_for(purpose, req):
    """Canonical bound parameters for sealed-*-auth-v2 transcripts."""
    if purpose == "inbox":
        return {"after_id": int(getattr(req, "after_id", 0) or 0)}
    if purpose == "inbox-ack":
        ids = []
        for raw in getattr(req, "message_ids", None) or []:
            try:
                mid = int(raw)
            except (TypeError, ValueError):
                continue
            if mid > 0:
                ids.append(mid)
        return {"message_ids": list(dict.fromkeys(ids))[:400]}
    if purpose == "xftp-create":
        return {
            "chunk_size": int(req.chunk_size),
            "n_chunks": int(req.n_chunks),
        }
    return None


def _authed_user(req, purpose):
    try:
        username = protocol.normalize_username(req.username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    keys = database.get_public_keys(username)
    if not keys:
        raise HTTPException(status_code=404, detail="User not found")
    params = _auth_params_for(purpose, req)
    if not _verify_relay_auth(
        username,
        req.timestamp,
        req.nonce,
        req.signature,
        keys,
        purpose,
        params=params,
    ):
        raise HTTPException(status_code=401, detail="Authentication failed")
    return username, keys


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    public_keys: dict
    identity_sig: str = Field(min_length=20, max_length=16384)
    invite: str = Field(default="", max_length=128)


class MessageRequest(BaseModel):
    sender: str = Field(min_length=3, max_length=32)
    recipient: str = Field(min_length=3, max_length=32)
    payload: dict


class InboxAuthRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    timestamp: int
    nonce: str = Field(min_length=16, max_length=MAX_AUTH_NONCE_CHARS)
    signature: str = Field(min_length=20, max_length=MAX_AUTH_SIGNATURE_B64)
    after_id: int = Field(default=0, ge=0)


class InboxAckRequest(InboxAuthRequest):
    message_ids: list = Field(default_factory=list, max_length=400)


class XftpCreateRequest(InboxAuthRequest):
    chunk_size: int = Field(gt=0)
    n_chunks: int = Field(gt=0)


class ConnectionManager:
    def __init__(self):
        self.active = {}
        self.identity_versions = {}

    async def connect(self, username, ws, identity_version=1):
        old = self.active.get(username)
        if old is not None:
            try:
                await old.close()
            except Exception:
                pass
        self.active[username] = ws
        self.identity_versions[username] = int(identity_version or 1)

    def disconnect(self, username, ws=None):
        if ws is None or self.active.get(username) is ws:
            self.active.pop(username, None)
            self.identity_versions.pop(username, None)

    def invalidate(self, username):
        """Drop live sessions after identity replacement (migration)."""
        ws = self.active.pop(username, None)
        self.identity_versions.pop(username, None)
        return ws

    def session_valid(self, username, expected_version):
        return self.identity_versions.get(username) == int(expected_version or 1)

    async def push(self, username, message):
        ws = self.active.get(username)
        if ws is None:
            return False
        try:
            await ws.send_json(message)
            return True
        except Exception:
            self.disconnect(username, ws)
            return False


manager = ConnectionManager()


@app.get("/")
def home():
    return {
        "status": "running",
        "service": "Sealed relay",
    }


def _public_keys_size_ok(pubs) -> bool:
    try:
        return len(json.dumps(pubs, separators=(",", ":"))) <= MAX_PUBLIC_KEYS_JSON
    except (TypeError, ValueError):
        return False


@app.post("/register")
async def register(request: Request):
    if not _rate_ok("reg:" + _client_ip(request), 8, 3600):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    req = _model_from_strict(RegisterRequest, body)
    try:
        username = protocol.normalize_username(req.username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    pubs = req.public_keys
    if not isinstance(pubs, dict) or not _public_keys_size_ok(pubs):
        raise HTTPException(status_code=400, detail="Identity bundle too large or invalid")
    if isinstance(pubs, dict) and pubs.get("suite") == pq_identity.SUITE_ID:
        bundle = dict(pubs)
        if "signature" not in bundle:
            bundle["signature"] = req.identity_sig
        bundle["username"] = username
        if not pq_identity.verify_identity_bundle(bundle):
            raise HTTPException(status_code=400, detail="Identity signature invalid")
        success = database.register_user_db(username, bundle, bundle["signature"])
        if not success:
            raise HTTPException(status_code=400, detail="Username taken")
        fp = pq_identity.public_fingerprint(bundle)
        return {
            "msg": "Registered successfully",
            "username": username,
            "fingerprint": fp,
            "suite": pq_identity.SUITE_ID,
        }

    # COR-08: classical RSA registration is educational / recovery only.
    if os.environ.get("SEALED_ALLOW_CLASSICAL_REGISTER", "").strip() != "1":
        raise HTTPException(
            status_code=400,
            detail=(
                "Classical RSA registration disabled for operational cutover. "
                "Register sealed-pq-v1, or set SEALED_ALLOW_CLASSICAL_REGISTER=1 "
                "only for isolated educational relays."
            ),
        )
    if not protocol.verify_identity_bundle(username, pubs, req.identity_sig):
        raise HTTPException(status_code=400, detail="Identity signature invalid")
    success = database.register_user_db(username, pubs, req.identity_sig)
    if not success:
        raise HTTPException(status_code=400, detail="Username taken")
    fp = protocol.public_fingerprint(pubs)
    return {
        "msg": "Registered successfully",
        "username": username,
        "fingerprint": fp,
        "suite": "classical-rsa",
        "note": "Classical registration is non-default (SEALED_ALLOW_CLASSICAL_REGISTER=1).",
    }


class MigratePqRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    timestamp: int
    nonce: str = Field(min_length=16, max_length=MAX_AUTH_NONCE_CHARS)
    classical_signature: str = Field(min_length=20, max_length=MAX_AUTH_SIGNATURE_B64)
    public_keys: dict
    identity_sig: str = Field(min_length=20, max_length=16384)


@app.post("/identity/migrate-pq")
async def migrate_to_pq(request: Request):
    """Replace a classical RSA identity with sealed-pq-v1 (COR-06).

    Requires a fresh classical RSA signature over the new PQ fingerprint.
    Classical continuity does not establish quantum-resistant identity binding;
    contacts should re-verify the new fingerprint out of band.
    """
    if not _rate_ok("mig:" + _client_ip(request), 10, 3600):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    req = _model_from_strict(MigratePqRequest, body)
    try:
        username = protocol.normalize_username(req.username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    existing = database.get_user_bundle(username)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")
    old_pubs = existing["public_keys"]
    if pq_auth.is_pq_public_keys(old_pubs):
        raise HTTPException(status_code=400, detail="Account is already PQ")
    if not isinstance(old_pubs, dict) or "rsa" not in old_pubs:
        raise HTTPException(status_code=400, detail="Classical RSA identity required")
    if not isinstance(req.public_keys, dict) or not _public_keys_size_ok(req.public_keys):
        raise HTTPException(status_code=400, detail="Identity bundle too large or invalid")
    bundle = dict(req.public_keys)
    if "signature" not in bundle:
        bundle["signature"] = req.identity_sig
    bundle["username"] = username
    if bundle.get("suite") != pq_identity.SUITE_ID:
        raise HTTPException(status_code=400, detail="Migration target must be sealed-pq-v1")
    if not pq_identity.verify_identity_bundle(bundle):
        raise HTTPException(status_code=400, detail="PQ identity signature invalid")
    pq_fp = pq_identity.public_fingerprint(bundle)
    if not protocol.verify_migrate_pq_authorization(
        username,
        req.timestamp,
        req.nonce,
        req.classical_signature,
        old_pubs["rsa"],
        pq_fp,
    ):
        raise HTTPException(status_code=401, detail="Classical migration authorization failed")
    if not _fresh_nonce("migrate-pq:" + username + ":" + str(req.nonce)):
        raise HTTPException(status_code=401, detail="Replayed migration")
    # Conditional replace against the classical identity_sig observed at auth time.
    expected_sig = existing.get("identity_sig") or ""
    if not database.replace_user_keys_if(
        username, expected_sig, bundle, bundle["signature"]
    ):
        raise HTTPException(
            status_code=409,
            detail="Identity changed concurrently; migration aborted",
        )
    # Drop classical authenticated WebSocket; client must re-auth under PQ keys.
    manager.invalidate(username)
    return {
        "ok": True,
        "username": username,
        "suite": pq_identity.SUITE_ID,
        "fingerprint": pq_fp,
        "identity_version": database.get_identity_version(username),
        "note": "Contacts must re-verify this PQ fingerprint; classical continuity is not PQ-binding.",
    }


class RotatePqRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    timestamp: int
    nonce: str = Field(min_length=16, max_length=MAX_AUTH_NONCE_CHARS)
    old_key_id: str = Field(min_length=16, max_length=16)
    expected_identity_version: int = Field(ge=1)
    scope: str = Field(min_length=3, max_length=8)
    rotation_signature: str = Field(min_length=20, max_length=16384)
    public_keys: dict
    identity_sig: str = Field(min_length=20, max_length=16384)


@app.post("/identity/rotate-pq")
async def rotate_pq_identity(request: Request):
    """Authenticated PQ→PQ identity rotation (COR-05).

    The currently registered ML-DSA-65 key must authorize the new sealed-pq-v1
    bundle. Classical RSA auth cannot rotate a PQ account. Contacts must
    re-verify the new fingerprint (TOFU mismatch — no silent overwrite).

    Idempotent ``already`` responses (same registered key_id/fingerprint) are a
    public no-op: they do not mutate state and do not prove a fresh authenticated
    transition. Clients recovering from response loss must still match the
    pending target fingerprint locally.
    """
    if not _rate_ok("rot:" + _client_ip(request), 10, 3600):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    req = _model_from_strict(RotatePqRequest, body)
    try:
        username = protocol.normalize_username(req.username)
        scope = pq_rotate.normalize_scope(req.scope)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    existing = database.get_user_bundle(username)
    if not existing:
        raise HTTPException(status_code=404, detail="User not found")
    old_pubs = existing["public_keys"]
    if not pq_auth.is_pq_public_keys(old_pubs):
        raise HTTPException(
            status_code=400,
            detail="PQ identity required; use /identity/migrate-pq for classical accounts",
        )
    current_ver = int(existing.get("identity_version") or 1)
    if type(req.expected_identity_version) is not int:
        raise HTTPException(status_code=422, detail="expected_identity_version must be int")
    if int(req.expected_identity_version) != current_ver:
        raise HTTPException(
            status_code=409,
            detail="Stale identity_version; refresh and retry rotation",
        )
    stored_key_id = old_pubs.get("key_id")
    if not isinstance(stored_key_id, str) or stored_key_id != req.old_key_id:
        raise HTTPException(
            status_code=409,
            detail="Stale old_key_id; identity changed concurrently",
        )
    if not isinstance(req.public_keys, dict) or not _public_keys_size_ok(req.public_keys):
        raise HTTPException(status_code=400, detail="Identity bundle too large or invalid")
    bundle = dict(req.public_keys)
    if "signature" not in bundle:
        bundle["signature"] = req.identity_sig
    bundle["username"] = username
    if bundle.get("suite") != pq_identity.SUITE_ID:
        raise HTTPException(status_code=400, detail="Rotation target must be sealed-pq-v1")
    if not pq_identity.verify_identity_bundle(bundle):
        raise HTTPException(status_code=400, detail="PQ identity signature invalid")
    new_fp = pq_identity.public_fingerprint(bundle)
    old_fp = pq_identity.public_fingerprint(old_pubs)
    # Idempotent public no-op when the registered bundle already is the request
    # target (same key_id/fingerprint). Does not mutate or prove a new transition.
    if protocol.fingerprint_equal(old_fp, new_fp) and old_pubs.get("key_id") == bundle.get(
        "key_id"
    ):
        return {
            "ok": True,
            "username": username,
            "suite": pq_identity.SUITE_ID,
            "fingerprint": new_fp,
            "identity_version": current_ver,
            "scope": scope,
            "already": True,
            "note": "Identity already matches rotation target; contacts should re-verify if newly rotated.",
        }
    try:
        pq_rotate.enforce_rotation_scope(old_pubs, bundle, scope)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    if not pq_rotate.verify_rotation_authorization(
        username,
        req.timestamp,
        req.nonce,
        old_key_id=req.old_key_id,
        expected_identity_version=req.expected_identity_version,
        scope=scope,
        new_fingerprint=new_fp,
        rotation_signature_b64=req.rotation_signature,
        old_sig_public=_pq_sig_public(old_pubs),
    ):
        raise HTTPException(status_code=401, detail="PQ rotation authorization failed")
    if not _fresh_nonce("rotate-pq:" + username + ":" + str(req.nonce)):
        raise HTTPException(status_code=401, detail="Replayed rotation")
    expected_sig = existing.get("identity_sig") or ""
    if not database.replace_user_keys_if(
        username, expected_sig, bundle, bundle["signature"]
    ):
        raise HTTPException(
            status_code=409,
            detail="Identity changed concurrently; rotation aborted",
        )
    manager.invalidate(username)
    return {
        "ok": True,
        "username": username,
        "suite": pq_identity.SUITE_ID,
        "fingerprint": new_fp,
        "identity_version": database.get_identity_version(username),
        "scope": scope,
        "note": "Contacts must re-verify this PQ fingerprint; prior TOFU pins are invalid.",
    }


@app.get("/keys/{username}")
def get_keys(username: str, request: Request):
    if not _rate_ok("keys:" + _client_ip(request), 120, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    try:
        username = protocol.normalize_username(username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    bundle = database.get_user_bundle(username)
    if not bundle:
        raise HTTPException(status_code=404, detail="User not found")
    pubs = bundle["public_keys"]
    ident_ver = int(bundle.get("identity_version") or 1)
    if pq_auth.is_pq_public_keys(pubs):
        full = dict(pubs)
        if "signature" not in full:
            full["signature"] = bundle["identity_sig"]
        if not pq_identity.verify_identity_bundle(full):
            raise HTTPException(status_code=500, detail="Stored identity bundle is corrupt")
        return {
            "username": username,
            "public_keys": full,
            "identity_sig": full["signature"],
            "fingerprint": pq_identity.public_fingerprint(full),
            "suite": pq_identity.SUITE_ID,
            "identity_version": ident_ver,
        }
    if not protocol.verify_identity_bundle(username, pubs, bundle["identity_sig"]):
        raise HTTPException(status_code=500, detail="Stored identity bundle is corrupt")
    bundle["fingerprint"] = protocol.public_fingerprint(pubs)
    bundle["identity_version"] = ident_ver
    return bundle


def _accept_envelope(sender, recipient, payload):
    try:
        sender = protocol.normalize_username(sender)
        recipient = protocol.normalize_username(recipient)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    sender_keys = database.get_public_keys(sender)
    if not sender_keys:
        raise HTTPException(status_code=404, detail="Sender not found")
    if not database.get_public_keys(recipient):
        raise HTTPException(status_code=404, detail="Recipient not found")
    raw = str(payload)
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise HTTPException(status_code=400, detail="Envelope too large")

    recipient_keys = database.get_public_keys(recipient)
    # Enforce sender∩recipient suite policy on the relay (COR-02), not only GUI.
    sender_pq = pq_auth.is_pq_public_keys(sender_keys)
    recipient_pq = pq_auth.is_pq_public_keys(recipient_keys)

    if sender_pq:
        if not recipient_pq:
            raise HTTPException(
                status_code=400,
                detail="PQ sender cannot deliver to classical recipient",
            )
        if not isinstance(payload, dict) or payload.get("suite") != pq_envelope.SUITE_ID:
            raise HTTPException(status_code=400, detail="PQ identity requires sealed-pq-v1 envelope")
        ok, reason = pq_envelope.verify_send_envelope(
            sender, recipient, payload, _pq_sig_public(sender_keys)
        )
        if not ok:
            raise HTTPException(status_code=400, detail=reason)
        # Replay claim is deferred until durable accept in _deliver (COR-04).
        return sender, recipient, payload, payload.get("msg_nonce")

    if recipient_pq:
        raise HTTPException(
            status_code=400,
            detail="Classical sender cannot deliver to PQ recipient",
        )
    if isinstance(payload, dict) and payload.get("suite") == pq_envelope.SUITE_ID:
        raise HTTPException(status_code=400, detail="Classical identity cannot send PQ envelope")
    # COR-08: classical↔classical send requires explicit educational isolation.
    # SEALED_ALLOW_CLASSICAL_MESSAGING alone is insufficient — also require
    # SEALED_EDUCATIONAL_RELAY=1 so a stray env var cannot downgrade production.
    messaging_ok = os.environ.get("SEALED_ALLOW_CLASSICAL_MESSAGING", "").strip() == "1"
    educational = os.environ.get("SEALED_EDUCATIONAL_RELAY", "").strip() == "1"
    if not (messaging_ok and educational):
        raise HTTPException(
            status_code=403,
            detail=(
                "Classical messaging disabled: migrate to sealed-pq-v1. "
                "Inbox retrieval and /identity/migrate-pq remain available. "
                "Isolated educational relays must set both "
                "SEALED_EDUCATIONAL_RELAY=1 and SEALED_ALLOW_CLASSICAL_MESSAGING=1 "
                "(use a separate SEALED_DB / data directory)."
            ),
        )
    if "rsa" not in sender_keys:
        raise HTTPException(status_code=400, detail="Sender identity incomplete")
    ok, reason = protocol.verify_send_payload(
        sender, recipient, payload, sender_keys["rsa"].encode()
    )
    if not ok:
        raise HTTPException(status_code=400, detail=reason)
    return sender, recipient, payload, payload.get("nonce")


async def _deliver(sender, recipient, payload, replay_nonce):
    """Durably queue first, then attempt live push (at-least-once).

    Identical retries of an already-accepted envelope succeed without
    consuming additional inbox capacity.
    """
    if not _rate_ok("in:" + recipient, 120, 60):
        raise HTTPException(status_code=429, detail="Recipient is receiving too fast")
    if not _rate_ok("pair:" + sender + ":" + recipient, 40, 60):
        raise HTTPException(status_code=429, detail="Too many messages to that user")
    try:
        prior = database.lookup_accepted_replay(sender, recipient, replay_nonce, payload)
    except database.ReplayConflict:
        raise HTTPException(status_code=400, detail="Replayed envelope") from None
    if prior is not None:
        return sender, recipient, payload, prior
    count, nbytes = database.inbox_usage(recipient)
    extra = json_size(payload)
    if count >= MAX_INBOX_MESSAGES or nbytes + extra > MAX_INBOX_BYTES:
        raise HTTPException(status_code=507, detail="Recipient inbox is full")
    # Replay retention matches durable offline open window (not short auth window).
    try:
        mid = database.accept_message(
            sender,
            recipient,
            payload,
            replay_nonce,
            ttl_seconds=protocol.MESSAGE_MAX_AGE_SECONDS,
        )
        duplicate = False
    except database.ReplayDuplicate as dup:
        mid = dup.message_id
        duplicate = True
    except database.ReplayConflict:
        raise HTTPException(status_code=400, detail="Replayed envelope") from None
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    if not duplicate:
        await manager.push(
            recipient,
            {"type": "msg", "from": sender, "payload": payload, "id": mid},
        )
    return sender, recipient, payload, mid


def json_size(payload):
    return len(json.dumps(payload, separators=(",", ":")))


@app.post("/send")
async def send_message(request: Request):
    # Parse raw body with duplicate-key rejection before pydantic/framework merge (COR-01).
    if not _rate_ok("send:" + _client_ip(request), 90, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    sender, recipient, payload, replay_nonce = _accept_envelope(
        body.get("sender"), body.get("recipient"), body.get("payload")
    )
    _, _, _, mid = await _deliver(sender, recipient, payload, replay_nonce)
    return {"msg": "Message queued for delivery", "id": mid}


@app.post("/inbox")
async def get_inbox(request: Request):
    if not _rate_ok("inbox:" + _client_ip(request), 60, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    req = _model_from_strict(InboxAuthRequest, body)
    username, _keys = _authed_user(req, purpose="inbox")
    if not _fresh_nonce("inbox:" + username + ":" + str(req.nonce)):
        raise HTTPException(status_code=401, detail="Replayed inbox auth")
    database.expire_messages(protocol.MESSAGE_MAX_AGE_SECONDS)
    after_id = getattr(req, "after_id", 0) or 0
    page = database.fetch_messages_page(username, after_id=after_id)
    return {
        "messages": page["messages"],
        "next_after_id": page["next_after_id"],
        "has_more": page["has_more"],
    }


@app.post("/inbox/ack")
async def ack_inbox(request: Request):
    if not _rate_ok("inbox-ack:" + _client_ip(request), 60, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    req = _model_from_strict(InboxAckRequest, body)
    username, _keys = _authed_user(req, purpose="inbox-ack")
    if not _fresh_nonce("inbox-ack:" + username + ":" + str(req.nonce)):
        raise HTTPException(status_code=401, detail="Replayed inbox ack auth")
    deleted = database.ack_messages(username, req.message_ids)
    return {"ok": True, "deleted": deleted}


@app.post("/ice")
async def get_ice(request: Request):
    if not _rate_ok("ice:" + _client_ip(request), 30, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    req = _model_from_strict(InboxAuthRequest, body)
    username, _keys = _authed_user(req, purpose="ice")
    if not _fresh_nonce("ice:" + username + ":" + str(req.nonce)):
        raise HTTPException(status_code=401, detail="Replayed ice auth")
    return {"iceServers": ice_servers()}


def _xftp_http_error(exc):
    if isinstance(exc, PermissionError):
        raise HTTPException(status_code=401, detail=str(exc) or "Unauthorized")
    if isinstance(exc, FileNotFoundError):
        raise HTTPException(status_code=404, detail=str(exc) or "Not found")
    if isinstance(exc, ValueError):
        raise HTTPException(status_code=400, detail=str(exc))
    raise HTTPException(status_code=400, detail="XFTP error")


def _xftp_token(request, kind):
    header = "x-sealed-put" if kind == "put" else "x-sealed-get"
    return (request.headers.get(header) or "").strip()


async def _xftp_limited_body(request):
    pieces = []
    total = 0
    async for piece in request.stream():
        total += len(piece)
        if total > xftp.MAX_CHUNK_WIRE:
            raise HTTPException(status_code=413, detail="Chunk too large")
        pieces.append(piece)
    return b"".join(pieces)


@app.post("/xftp/create")
async def xftp_create(request: Request):
    if not _rate_ok("xftp-c:" + _client_ip(request), 20, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    body = await _strict_json_object(request)
    req = _model_from_strict(XftpCreateRequest, body)
    username, _keys = _authed_user(req, purpose="xftp-create")
    if not _fresh_nonce("xftp-c:" + req.username + ":" + str(req.nonce)):
        raise HTTPException(status_code=401, detail="Replayed xftp auth")
    try:
        return xftp.create(req.chunk_size, req.n_chunks, owner=username)
    except Exception as exc:
        _xftp_http_error(exc)


@app.put("/xftp/{file_id}/{index}")
async def xftp_put(file_id: str, index: int, request: Request):
    if not _rate_ok("xftp-p:" + _client_ip(request), 600, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    put_secret = _xftp_token(request, "put")
    data = await _xftp_limited_body(request)
    try:
        return xftp.put_chunk(file_id, index, put_secret, data)
    except Exception as exc:
        _xftp_http_error(exc)


@app.get("/xftp/{file_id}/{index}")
def xftp_get(file_id: str, index: int, request: Request):
    if not _rate_ok("xftp-g:" + _client_ip(request), 600, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    get_secret = _xftp_token(request, "get")
    try:
        data = xftp.get_chunk(file_id, index, get_secret)
    except Exception as exc:
        _xftp_http_error(exc)
        return
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Cache-Control": "no-store"},
    )


@app.delete("/xftp/{file_id}")
def xftp_delete(file_id: str, request: Request):
    if not _rate_ok("xftp-d:" + _client_ip(request), 40, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    put_secret = _xftp_token(request, "put")
    try:
        xftp.delete_file(file_id, put_secret)
    except Exception as exc:
        _xftp_http_error(exc)
    return {"ok": True}


async def _ws_receive_object(ws: WebSocket):
    """Strict JSON object receive — reject duplicate fields (COR-01)."""
    message = await ws.receive()
    if message.get("type") == "websocket.disconnect":
        raise WebSocketDisconnect(message.get("code") or 1000)
    text = message.get("text")
    if text is None and message.get("bytes") is not None:
        text = message["bytes"].decode("utf-8")
    if not isinstance(text, str):
        raise ValueError("expected text frame")
    data = protocol.strict_json_loads(text)
    if not isinstance(data, dict):
        raise ValueError("expected json object")
    return data


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    username = None
    try:
        first = await _ws_receive_object(ws)
        if first.get("type") != "auth":
            await ws.close(code=1008)
            return
        username = protocol.normalize_username(first.get("username"))
        keys = database.get_public_keys(username)
        if not keys:
            await ws.close(code=1008)
            return
        nonce = first.get("nonce")
        signature = first.get("signature")
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= MAX_AUTH_NONCE_CHARS):
            await ws.close(code=1008)
            return
        if not isinstance(signature, str) or not (
            20 <= len(signature) <= MAX_AUTH_SIGNATURE_B64
        ):
            await ws.close(code=1008)
            return
        if not _verify_relay_auth(
            username,
            first.get("timestamp"),
            nonce,
            signature,
            keys,
            "ws",
        ):
            await ws.close(code=1008)
            return
        if not _fresh_nonce("ws:" + username + ":" + str(first.get("nonce"))):
            await ws.close(code=1008)
            return
        ident_ver = database.get_identity_version(username) or 1
        await manager.connect(username, ws, identity_version=ident_ver)
        await ws.send_json(
            {"type": "ok", "username": username, "identity_version": ident_ver}
        )
        # First bounded page only; remaining drain via /inbox pagination.
        page = database.fetch_messages_page(username, limit=50)
        if page["messages"]:
            await ws.send_json(
                {
                    "type": "queued",
                    "messages": page["messages"],
                    "has_more": page["has_more"],
                    "next_after_id": page["next_after_id"],
                }
            )
        sent = 0
        window_start = time.time()
        while True:
            data = await _ws_receive_object(ws)
            # Recheck after each frame: migration may have invalidated mid-await.
            if not manager.session_valid(username, ident_ver):
                await ws.close(code=1008)
                return
            # Bound session identity_version to the currently stored key bundle.
            current_ver = database.get_identity_version(username)
            if current_ver is None or int(current_ver) != int(ident_ver):
                manager.invalidate(username)
                await ws.close(code=1008)
                return
            if data.get("type") == "ping":
                await ws.send_json({"type": "pong"})
                continue
            if data.get("type") == "ack":
                ids = data.get("message_ids") or []
                deleted = database.ack_messages(username, ids)
                await ws.send_json({"type": "acked", "deleted": deleted})
                continue
            if data.get("type") == "send":
                now = time.time()
                if now - window_start > 60:
                    sent = 0
                    window_start = now
                sent += 1
                if sent > 90:
                    await ws.send_json({"type": "error", "detail": "Too many attempts"})
                    continue
                try:
                    sender, recipient, payload, replay_nonce = _accept_envelope(
                        username, data.get("to"), data.get("payload") or {}
                    )
                except HTTPException as e:
                    await ws.send_json({"type": "error", "detail": e.detail})
                    continue
                # Re-check before mutating durable state after auth work.
                if not manager.session_valid(username, ident_ver):
                    await ws.close(code=1008)
                    return
                try:
                    _, _, _, mid = await _deliver(
                        sender, recipient, payload, replay_nonce
                    )
                except HTTPException as e:
                    await ws.send_json({"type": "error", "detail": e.detail})
                    continue
                ack_nonce = payload.get("msg_nonce") or payload.get("nonce")
                await ws.send_json(
                    {"type": "sent", "to": recipient, "nonce": ack_nonce, "id": mid}
                )
    except WebSocketDisconnect:
        pass
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError, TypeError):
        # COR-01: malformed / duplicate-key frames must fail closed with an explicit close.
        try:
            await ws.close(code=1008)
        except Exception:
            pass
    finally:
        if username:
            manager.disconnect(username, ws)


def run_relay():
    import uvicorn
    assert_safe_bind()
    uvicorn.run(
        app,
        host=os.environ.get("SEALED_BIND", "127.0.0.1"),
        port=int(os.environ.get("SEALED_PORT", "8000")),
        proxy_headers=os.environ.get("SEALED_TRUST_PROXY") == "1",
        ws_max_size=WS_MAX_BYTES,
        timeout_keep_alive=120,
    )


if __name__ == "__main__":
    run_relay()
