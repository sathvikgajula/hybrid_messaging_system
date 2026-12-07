"""Desktop messenger client. Crypto stays in this process; the WebView is display-only."""
import base64
import errno
import hmac
import json
import os
import queue
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin

import requests
from websocket import WebSocketApp

import keyfile
import netconfig
import pq_client
import pq_identity
import protocol
from aes_utils import aes_decrypt_bytes, aes_encrypt
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256

SERVER, WS_URL = netconfig.load_relay_urls()
DATA_DIR = os.environ.get("SEALED_DATA_DIR") or os.path.join(
    os.path.expanduser("~"), ".sealed_messenger"
)
# Authenticated seen keys and content-digest rejects. Bounded FIFO retention in
# the encrypted keyfile; not a durable global replay DB (see COR-16/17).
MAX_SEEN = 400
CALL_OFFER_SECONDS = 90
_BLOB_ID_RE = re.compile(r"^[0-9a-f]{64}$")
# Classical label retained for UI metadata on RSA accounts; PQ accounts report suite id.
FRIEND_SCHEME = "rsa"
MAX_CHAT_MESSAGES = 400


def _guess_mime(name, data, mime=""):
    mime = (mime or "").strip()
    if mime.startswith("image/") or (mime and mime != "application/octet-stream"):
        return protocol.sanitize_mime(mime)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "image/gif"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    lower = str(name or "").lower()
    if lower.endswith(".png"):
        return "image/png"
    if lower.endswith(".jpg") or lower.endswith(".jpeg"):
        return "image/jpeg"
    if lower.endswith(".gif"):
        return "image/gif"
    if lower.endswith(".webp"):
        return "image/webp"
    return protocol.sanitize_mime(mime)


def _http_error(resp):
    try:
        detail = resp.json().get("detail")
        if isinstance(detail, str) and detail:
            return detail
    except Exception:
        pass
    text = (resp.text or "").strip()
    return text[:300] if text else f"HTTP {resp.status_code}"


class _XftpPersistError(RuntimeError):
    """Relay accepted a chunk but local durable commit failed (recoverable)."""


def _move_no_clobber(source, destination):
    """Atomically publish a complete file only if the destination does not exist."""
    if os.name == "nt":
        os.rename(source, destination)  # On Windows this refuses an existing file.
        return
    # Native exclusive rename also works on volumes without hard links.
    if sys.platform in ("darwin", "linux"):
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        paths = os.fsencode(source), os.fsencode(destination)
        if sys.platform == "darwin" and hasattr(libc, "renamex_np"):
            result = libc.renamex_np(*paths, 0x4)  # RENAME_EXCL
        elif sys.platform == "linux" and hasattr(libc, "renameat2"):
            result = libc.renameat2(-100, paths[0], -100, paths[1], 1)  # AT_FDCWD, RENAME_NOREPLACE
        else:
            result = None
        if result == 0:
            return
        if result is not None:
            err = ctypes.get_errno()
            if err not in (errno.ENOSYS, errno.ENOTSUP, errno.EINVAL):
                raise OSError(err, os.strerror(err), destination)
    os.link(source, destination)  # Atomic no-replace fallback; fail closed if unsupported.
    os.unlink(source)


def _sanitize_ice_servers(servers):
    if not isinstance(servers, list):
        return []
    out = []
    for item in servers[:8]:
        if not isinstance(item, dict):
            continue
        urls = item.get("urls")
        if isinstance(urls, list):
            urls = urls[0] if urls else ""
        if not isinstance(urls, str) or len(urls) > 200:
            continue
        lower = urls.lower()
        if not (lower.startswith("stun:") or lower.startswith("turn:") or lower.startswith("turns:")):
            continue
        if any(bad in lower for bad in ("javascript:", "data:", "http:", "https:", "file:")):
            continue
        entry = {"urls": urls}
        user = item.get("username")
        cred = item.get("credential")
        if isinstance(user, str) and isinstance(cred, str) and user and cred:
            if len(user) <= 128 and len(cred) <= 256:
                entry["username"] = user
                entry["credential"] = cred
        out.append(entry)
    return out


def _key_path(username):
    os.makedirs(DATA_DIR, exist_ok=True)
    safe = protocol.normalize_username(username)
    return os.path.join(DATA_DIR, f"{safe}.key.json")


def _empty_state():
    return {
        "tofu": {},
        "chats": {},
        "seen": [],
        "rejected": [],
        "pending_membership": {},
        "pending_outbox": {},
        "pending_xftp_upload": None,
        "pending_xftp_downloads": {},
    }


MAX_PENDING_OUTBOX = 64
MAX_PENDING_OUTBOX_BYTES = 16 * 1024 * 1024  # sealed JSON payload budget
MAX_PENDING_XFTP_DOWNLOADS = 8
# Measured sealed-pq-v1 JSON for an 8 MiB attachment approaches the 16 MiB
# outbox budget (~14.9 MiB). Cap durable inline attachments so a single file
# cannot exhaust the budget and still leave headroom for other pending ops.
# Larger files must use XFTP. protocol.MAX_FILE_BYTES remains the absolute
# historical inline codec limit; operational routing uses this durable cap.
MAX_INLINE_DURABLE_FILE_BYTES = 4 * 1024 * 1024


def estimate_inline_file_outbox_bytes(file_size: int) -> int:
    """Upper-bound sealed outbox JSON size for an inline file of ``file_size``.

    Empirically sealed JSON ≈ 1.78× raw + ~8 KiB PQ envelope overhead.
    """
    try:
        n = int(file_size)
    except (TypeError, ValueError):
        return MAX_PENDING_OUTBOX_BYTES + 1
    if n < 0:
        return MAX_PENDING_OUTBOX_BYTES + 1
    return int(n * 1.78) + 8192


def _size_label(n):
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB".strip()
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB".strip()
    return f"{n / (1024 * 1024 * 1024):.1f} GB".strip()


def _serve_ui():
    ui_dir = netconfig.resource_dir("ui")
    allowed = {"/", "/index.html", "/app.js", "/app.css"}

    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=ui_dir, **kwargs)

        def log_message(self, *_args):
            return

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path not in allowed:
                self.send_error(404)
                return
            super().do_GET()

        def do_POST(self):
            self.send_error(405)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    return f"http://127.0.0.1:{port}/index.html", httpd


class Messenger:
    def __init__(self):
        self.username = None
        self.keys = None
        self.passphrase = None
        self.state = _empty_state()
        self.events = queue.Queue()
        self.ws = None
        self.ws_thread = None
        self.lock = threading.RLock()
        self.active_chat = None
        self.online = False
        self.call = None
        self.ice_servers = []
        self._job = {"status": "idle"}
        self._xftp_tx = None
        self._inbox_drain_lock = threading.Lock()
        self._inbox_drain_gen = 0
        self._session_gen = 0

    def _emit(self, event):
        self.events.put(event)

    def _persist(self):
        if not (self.username and self.keys and self.passphrase):
            return
        stored = pq_client.serialize_keys_for_keyfile(self.keys)
        session = keyfile.save_keyfile(
            _key_path(self.username),
            self.username,
            stored,
            self.passphrase,
            self.state,
            session=getattr(self, "_key_session", None),
        )
        # Cache KDF result so routine messaging does not re-run PBKDF2 (COR-09).
        self._key_session = session

    def _clone_state(self):
        """Deep-copy durable client state for transactional ingest rollback."""
        return json.loads(json.dumps(self.state))

    def _restore_state(self, snapshot):
        if snapshot is None:
            return
        self.state = snapshot

    def _suite_label(self):
        if pq_client.is_pq_keys(self.keys):
            return pq_client.SUITE_PQ
        return FRIEND_SCHEME

    def _relay_auth(self, purpose, params=None):
        return pq_client.relay_auth_payload(
            self.username, self.keys, purpose=purpose, params=params
        )

    def _dedupe_key(self, sender, nonce):
        if not nonce:
            return None
        return f"{sender or ''}:{nonce}"

    def _mark_processed(self, key, *, bucket="seen"):
        """Record authenticated processing outcome. Rejects do not share `seen`."""
        if not key:
            return False
        items = self.state.setdefault(bucket, [])
        if key in items:
            return True
        items.append(key)
        if len(items) > MAX_SEEN:
            self.state[bucket] = items[-MAX_SEEN:]
        return False

    def _outbox_payload_bytes(self, payload):
        try:
            return len(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        except (TypeError, ValueError):
            return 0

    def _outbox_total_bytes(self, box=None):
        box = box if box is not None else (self.state.get("pending_outbox") or {})
        total = 0
        for entry in box.values():
            if not isinstance(entry, dict):
                continue
            n = entry.get("nbytes")
            if n is None:
                n = self._outbox_payload_bytes(entry.get("payload"))
            try:
                total += int(n or 0)
            except (TypeError, ValueError):
                total += self._outbox_payload_bytes(entry.get("payload"))
        return total

    def _remember_outbox(self, op_key, recipient, payload, *, meta=None):
        """Record a sealed outgoing envelope for durable retry.

        Returns True on success. Never silently evicts unresolved ops to make
        room — at capacity, refuse admission of a *new* key (updates to an
        existing op_key are always allowed so retries keep the same ciphertext).
        Bounded by entry count and sealed payload bytes.

        ``meta`` may carry non-sensitive finalization hints (chat_id, kind,
        preview, sha256, file_name). Private keys / file keys are never stored.
        """
        if not op_key or not isinstance(payload, dict):
            return False
        box = self.state.setdefault("pending_outbox", {})
        nbytes = self._outbox_payload_bytes(payload)
        prior = box.get(op_key) if isinstance(box.get(op_key), dict) else None
        prior_n = int(prior.get("nbytes") or 0) if prior else 0
        if op_key not in box and len(box) >= MAX_PENDING_OUTBOX:
            return False
        projected = self._outbox_total_bytes(box) - prior_n + nbytes
        if projected > MAX_PENDING_OUTBOX_BYTES and op_key not in box:
            return False
        if projected > MAX_PENDING_OUTBOX_BYTES and op_key in box and nbytes > prior_n:
            return False
        entry = {
            "recipient": recipient,
            "payload": payload,
            "ts": int(time.time()),
            "status": (prior or {}).get("status") or "pending",
            "nbytes": nbytes,
        }
        # Preserve prior finalization metadata across ciphertext updates.
        if prior:
            for k in (
                "chat_id",
                "kind",
                "preview",
                "sha256",
                "file_name",
                "mime",
                "size",
                "local_finalized",
                "relay_id",
                "group_op_id",
            ):
                if k in prior and k not in (meta or {}):
                    entry[k] = prior[k]
        if isinstance(meta, dict):
            for k in (
                "chat_id",
                "kind",
                "preview",
                "sha256",
                "file_name",
                "mime",
                "size",
                "group_op_id",
            ):
                if k in meta and meta[k] is not None:
                    entry[k] = meta[k]
        box[op_key] = entry
        return True

    def _clear_outbox(self, op_key):
        if not op_key:
            return
        (self.state.get("pending_outbox") or {}).pop(op_key, None)

    def _finalize_outbox_entry(self, op_key, entry=None):
        """Append local conversation state for an accepted outbox op, then clear.

        Idempotent: already-finalized entries are cleared without duplicating.
        """
        box = self.state.get("pending_outbox") or {}
        entry = entry if isinstance(entry, dict) else box.get(op_key)
        if not isinstance(entry, dict):
            return True
        if entry.get("local_finalized"):
            self._clear_outbox(op_key)
            return True
        chat_id = entry.get("chat_id")
        kind = entry.get("kind") or "message"
        # Group fan-out parents own the conversation append; per-recipient
        # outbox rows only track submission.
        if entry.get("group_op_id"):
            entry["local_finalized"] = True
            self._clear_outbox(op_key)
            return True
        if chat_id and chat_id in (self.state.get("chats") or {}):
            if kind == "file":
                name = entry.get("file_name") or "attachment"
                size = int(entry.get("size") or 0)
                preview = entry.get("preview") or f"📎 {name} ({_size_label(size)})"
                extra = {}
                if entry.get("sha256"):
                    extra["file"] = {
                        "name": name,
                        "mime": entry.get("mime") or "application/octet-stream",
                        "size": size,
                        "sha256": entry["sha256"],
                    }
                self._append_local(
                    chat_id, self.username, preview, self._suite_label(), extra or None
                )
            elif kind == "xftp":
                preview = entry.get("preview") or "📦 large file"
                extra = None
                offer = entry.get("xftp_offer")
                if isinstance(offer, dict):
                    # Keep secrets in encrypted state; snapshot strips them later.
                    extra = {"xftp": dict(offer)}
                self._append_local(
                    chat_id, self.username, preview, self._suite_label(), extra
                )
            elif kind == "message":
                preview = entry.get("preview")
                if preview:
                    self._append_local(
                        chat_id, self.username, preview, self._suite_label()
                    )
        entry["local_finalized"] = True
        self._clear_outbox(op_key)
        return True

    def list_pending_outbox(self):
        """Summaries only — never return sealed ciphertext to the WebView."""
        box = self.state.get("pending_outbox") or {}
        items = []
        for op_key, entry in box.items():
            if not isinstance(entry, dict):
                continue
            items.append(
                {
                    "op_key": op_key,
                    "recipient": entry.get("recipient"),
                    "status": entry.get("status") or "pending",
                    "ts": entry.get("ts"),
                    "nbytes": int(entry.get("nbytes") or 0),
                    "chat_id": entry.get("chat_id"),
                    "kind": entry.get("kind") or "message",
                    "preview": entry.get("preview"),
                    "local_finalized": bool(entry.get("local_finalized")),
                    "relay_id": entry.get("relay_id"),
                }
            )
        group_ops = []
        for op_id, op in (self.state.get("pending_group_ops") or {}).items():
            if not isinstance(op, dict):
                continue
            group_ops.append(
                {
                    "op_id": op_id,
                    "chat_id": op.get("chat_id"),
                    "kind": op.get("kind") or "message",
                    "status": op.get("status") or "pending",
                    "epoch": op.get("epoch"),
                    "pending": list(op.get("pending") or []),
                    "done": list(op.get("done") or []),
                    "preview": op.get("preview"),
                }
            )
        return {
            "ok": True,
            "count": len(items),
            "bytes": self._outbox_total_bytes(box),
            "limit_count": MAX_PENDING_OUTBOX,
            "limit_bytes": MAX_PENDING_OUTBOX_BYTES,
            "max_inline_file_bytes": MAX_INLINE_DURABLE_FILE_BYTES,
            "items": items,
            "group_ops": group_ops,
        }

    def cancel_pending_outbox(self, op_key):
        if not op_key:
            return {"ok": False, "error": "Missing op_key"}
        with self.lock:
            box = self.state.get("pending_outbox") or {}
            entry = box.get(op_key)
            if not isinstance(entry, dict):
                return {"ok": False, "error": "Unknown pending operation"}
            status = entry.get("status") or "pending"
            if status == "accepted":
                # Already accepted by relay — cancel only stops local retry /
                # finalization bookkeeping. Does not recall a delivered message.
                snapshot = dict(entry)
                self._clear_outbox(op_key)
                try:
                    self._persist()
                except Exception as e:
                    box[op_key] = snapshot
                    return {
                        "ok": False,
                        "error": f"Cancel persist failed: {e}",
                        "code": "persist_failed",
                        "remote": "accepted",
                    }
                return {
                    "ok": True,
                    "cancelled": op_key,
                    "remote": "accepted",
                    "note": "Relay already accepted this envelope; cancel stops local bookkeeping only.",
                }
            # Non-accepted entries may still have been submitted (lost response).
            # Do not claim confirmed remote non-delivery.
            if status in ("ambiguous", "submitted", "in_flight"):
                remote = "acceptance_unknown"
            elif entry.get("submit_attempted") or entry.get("ambiguous"):
                remote = "acceptance_unknown"
            else:
                remote = "local_cancel_only"
            snapshot = dict(entry)
            self._clear_outbox(op_key)
            try:
                self._persist()
            except Exception as e:
                # Restore so cancellation is not reported as durable.
                box[op_key] = snapshot
                return {
                    "ok": False,
                    "error": f"Cancel persist failed: {e}",
                    "code": "persist_failed",
                    "remote": remote,
                }
        return {
            "ok": True,
            "cancelled": op_key,
            "remote": remote,
            "note": (
                "Local retry cancelled; remote acceptance may still be unknown."
                if remote == "acceptance_unknown"
                else "Local pending operation cancelled."
            ),
        }

    def _outbox_group_submit_allowed(self, op_key, entry, recipient):
        """Enforce current membership/epoch for any new group-child submission.

        Historical acceptance is preserved; this only gates *new* network
        submissions (including individual outbox retries).
        """
        group_op_id = entry.get("group_op_id")
        chat_id = entry.get("chat_id")
        chat = (self.state.get("chats") or {}).get(chat_id) if chat_id else None
        is_group = bool(group_op_id) or (
            isinstance(chat_id, str) and chat_id.startswith("group:")
        ) or (isinstance(chat, dict) and chat.get("type") == "group")
        if not is_group:
            return True, None
        parent = (
            (self.state.get("pending_group_ops") or {}).get(group_op_id)
            if group_op_id
            else None
        )
        if parent is not None:
            ok, err, eligible = self._revalidate_group_op(parent, chat)
            if not ok:
                return False, err or "stale group operation"
            if entry.get("status") != "accepted" and recipient not in eligible:
                return (
                    False,
                    f"@{recipient} is not eligible under current membership",
                )
            return True, None
        # Missing parent: current membership alone does not authorize a new
        # submission of ordinary durable group content (epoch/context unknown).
        return (
            False,
            "missing parent group operation; refusing new group submission",
        )

    def retry_pending_outbox(self, op_key=None):
        """Retransmit sealed ciphertext and finalize local state on accept."""
        box = dict(self.state.get("pending_outbox") or {})
        if op_key:
            keys = [op_key] if op_key in box else []
        else:
            keys = list(box.keys())
        if not keys:
            return {"ok": True, "retried": 0}
        retried = 0
        finalized = 0
        errors = []
        for key in keys:
            entry = (self.state.get("pending_outbox") or {}).get(key)
            if not isinstance(entry, dict):
                continue
            # Skip cancelled-marker / group-child ops that are already done.
            if entry.get("status") == "cancelled":
                continue
            if entry.get("status") == "blocked_identity":
                errors.append(
                    f"{key}: blocked after identity rotation "
                    f"({entry.get('blocked_reason') or 'cannot retransmit'})"
                )
                continue
            recipient = entry.get("recipient")
            sealed = entry.get("payload")
            if not recipient or not isinstance(sealed, dict):
                errors.append(f"{key}: corrupt pending entry")
                continue
            if entry.get("status") == "accepted" and not entry.get("local_finalized"):
                with self.lock:
                    self._finalize_outbox_entry(key, entry)
                    try:
                        self._persist()
                    except Exception as e:
                        errors.append(f"{key}: finalize persist failed: {e}")
                        continue
                finalized += 1
                retried += 1
                continue
            allowed, auth_err = self._outbox_group_submit_allowed(key, entry, recipient)
            if not allowed:
                errors.append(f"{key}: {auth_err}")
                continue
            result = self._send_envelope(
                recipient,
                "",  # unused when sealed provided
                self._suite_label(),
                op_key=key,
                sealed=sealed,
            )
            retried += 1
            if not result.get("ok"):
                errors.append(f"{key}: {result.get('error')}")
                continue
            with self.lock:
                cur = (self.state.get("pending_outbox") or {}).get(key)
                if isinstance(cur, dict):
                    cur["status"] = "accepted"
                    if result.get("id") is not None:
                        cur["relay_id"] = result.get("id")
                    self._finalize_outbox_entry(key, cur)
                try:
                    self._persist()
                except Exception as e:
                    errors.append(f"{key}: finalize persist failed: {e}")
                    continue
            finalized += 1
        out = {"ok": not errors, "retried": retried, "finalized": finalized}
        if errors:
            out["error"] = "; ".join(errors[:5])
            out["code"] = "partial"
        return out

    def _mark_seen(self, nonce):
        # Legacy helper — prefer _mark_processed with sender-scoped keys.
        return self._mark_processed(nonce, bucket="seen")

    def _blob_dir(self):
        path = os.path.join(DATA_DIR, f"{self.username}.blobs")
        os.makedirs(path, exist_ok=True)
        return path

    def _blob_dir_has_files(self):
        """Return True if encrypted attachment files exist.

        Raises OSError when the directory cannot be inspected — callers must
        not treat inspection failure as an empty directory.
        """
        path = os.path.join(DATA_DIR, f"{self.username}.blobs")
        if not os.path.isdir(path):
            return False
        for name in os.listdir(path):
            if name.endswith(".tmp"):
                continue
            if _BLOB_ID_RE.fullmatch(name) and os.path.isfile(
                os.path.join(path, name)
            ):
                return True
        return False

    def _blob_key(self, *, create=True):
        """Account-scoped AES-256 key for local attachment ciphertext.

        A valid existing key is always reused. A new key is generated only when
        no usable key is present and no encrypted attachments already exist.
        Missing/corrupt keys with existing blob files fail closed — lost keys
        cannot be reconstructed. Directory inspection failure also fails closed.
        """
        lock = getattr(self, "lock", None)

        def _resolve():
            key_hex = self.state.get("blob_key")
            if isinstance(key_hex, str) and len(key_hex) == 64:
                try:
                    key = bytes.fromhex(key_hex)
                except ValueError:
                    key = None
                else:
                    if len(key) == 32:
                        return key
            # Invalid / missing key material.
            try:
                has_blobs = self._blob_dir_has_files()
            except OSError as e:
                raise RuntimeError(
                    "Cannot inspect attachment storage directory; refusing to "
                    "generate a new attachment key while prior ciphertext may exist."
                ) from e
            if has_blobs:
                raise RuntimeError(
                    "Attachment storage key is missing or corrupted while encrypted "
                    "attachments exist. Recovery requires a prior backup of the key "
                    "material; generating a new key would permanently orphan them."
                )
            if not create:
                raise RuntimeError("Attachment storage key not initialized")
            prior = self.state.get("blob_key")
            key_hex = get_random_bytes(32).hex()
            self.state["blob_key"] = key_hex
            try:
                self._persist()
            except Exception:
                if prior is None:
                    self.state.pop("blob_key", None)
                else:
                    self.state["blob_key"] = prior
                raise
            return bytes.fromhex(key_hex)

        if lock is not None:
            with lock:
                return _resolve()
        return _resolve()

    def _blob_path(self, digest):
        if not isinstance(digest, str) or not _BLOB_ID_RE.fullmatch(digest):
            raise ValueError("Invalid attachment id")
        return os.path.join(self._blob_dir(), digest)

    def _store_blob(self, digest, data):
        path = self._blob_path(digest)
        if os.path.exists(path):
            return
        sealed = aes_encrypt(data, self._blob_key())
        tmp = path + ".tmp"
        try:
            with open(tmp, "w") as f:
                f.write(sealed)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            raise

    def _load_blob(self, digest):
        try:
            path = self._blob_path(digest)
        except ValueError:
            return None
        if not os.path.exists(path):
            return None
        with open(path) as f:
            sealed = f.read()
        try:
            return aes_decrypt_bytes(sealed, self._blob_key(create=False))
        except RuntimeError:
            return None
        except Exception:
            return None

    def _ensure_dm(self, username, fingerprint):
        cid = f"dm:{username}"
        chats = self.state.setdefault("chats", {})
        if cid not in chats:
            chats[cid] = {
                "type": "dm",
                "title": username,
                "members": [self.username, username],
                "fingerprint": fingerprint,
                "messages": [],
                "updated": time.time(),
            }
        return cid

    def snapshot(self):
        with self.lock:
            if not self.username:
                return {"authed": False}
            chats = []
            for cid, chat in self.state.get("chats", {}).items():
                last = ""
                if chat["messages"]:
                    last_msg = chat["messages"][-1]
                    if last_msg.get("file"):
                        last = "📎 " + last_msg["file"]["name"]
                    elif last_msg.get("xftp"):
                        last = "📦 " + last_msg["xftp"]["name"]
                    else:
                        last = last_msg.get("text") or ""
                chats.append({
                    "id": cid,
                    "type": chat["type"],
                    "title": chat["title"],
                    "preview": last[:80],
                    "members": chat.get("members", []),
                    "fingerprint": self._fp_display(chat.get("fingerprint")),
                    "updated": chat.get("updated", 0),
                })
            chats.sort(key=lambda c: c["updated"], reverse=True)
            active = None
            if self.active_chat and self.active_chat in self.state["chats"]:
                ch = self.state["chats"][self.active_chat]
                messages = []
                for msg in ch["messages"][-200:]:
                    item = dict(msg)
                    if item.get("xftp"):
                        xf = dict(item["xftp"])
                        xf.pop("key", None)
                        xf.pop("get_secret", None)
                        item["xftp"] = xf
                    messages.append(item)
                active = {
                    "id": self.active_chat,
                    "type": ch["type"],
                    "title": ch["title"],
                    "members": ch.get("members", []),
                    "fingerprint": self._fp_display(ch.get("fingerprint")),
                    "messages": messages,
                    "can_call": ch["type"] in ("dm", "group") and len(ch.get("members") or []) >= 2,
                    "can_invite": ch["type"] == "group" and ch.get("creator") == self.username,
                }
            return {
                "authed": True,
                "username": self.username,
                "fingerprint": self._fp_display(pq_client.own_fingerprint(self.keys)),
                "online": self.online,
                "chats": chats,
                "active": active,
                "call": self._call_snapshot(),
                # Effective durable inline threshold (outbox-budget aware).
                "max_file_bytes": MAX_INLINE_DURABLE_FILE_BYTES,
                "max_inline_file_bytes": MAX_INLINE_DURABLE_FILE_BYTES,
                "max_protocol_file_bytes": protocol.MAX_FILE_BYTES,
                "max_xftp_bytes": protocol.MAX_XFTP_BYTES,
                "xftp_slice": protocol.XFTP_PUSH_SLICE,
                "max_call_participants": protocol.MAX_CALL_PARTICIPANTS,
                "ice_servers": list(self.ice_servers),
                "scheme": self._suite_label(),
                "needs_pq_migration": not pq_client.is_pq_keys(self.keys),
                "can_rotate_pq": pq_client.is_pq_keys(self.keys),
                "pending_rotation": bool(
                    isinstance(self.state, dict) and self.state.get("pending_rotation")
                ),
            }

    def poll(self):
        out = []
        while True:
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                break
        return out

    def job_status(self):
        return dict(self._job)

    def signup(self, username, passphrase, confirm, invite=""):
        if self._job.get("status") == "running":
            return {"ok": False, "error": "Already creating an account"}
        if passphrase != confirm:
            return {"ok": False, "error": "Passphrases do not match"}
        if not passphrase or len(passphrase) < 8:
            return {"ok": False, "error": "Use a passphrase of at least 8 characters"}
        try:
            username = protocol.normalize_username(username)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        if os.path.exists(_key_path(username)):
            return {"ok": False, "error": "A keyfile for that username already exists on this device. Log in instead."}

        self._job = {"status": "running", "message": "Generating keys…"}

        def work():
            try:
                suite = pq_client.default_suite_id()
                if suite == pq_client.SUITE_PQ:
                    self._job["message"] = "Generating ML-DSA / ML-KEM identity keys…"
                    keys = pq_identity.generate_pq_identity()
                else:
                    # Explicit SEALED_ALLOW_CLASSICAL_SIGNUP=1 educational path only.
                    self._job["message"] = "Generating RSA-2048 educational identity…"
                    keys = protocol.generate_user_keys(rsa_only=True)
                self._job["message"] = "Registering with the relay…"
                body = pq_client.register_body(username, keys)
                resp = requests.post(
                    urljoin(SERVER, "/register"),
                    json=body,
                    timeout=30,
                )
                if resp.status_code != 200:
                    self._job = {"status": "error", "error": _http_error(resp)}
                    self._emit({"type": "error", "error": _http_error(resp)})
                    return
                with self.lock:
                    self.username = username
                    self.keys = keys
                    self.passphrase = passphrase
                    self.state = _empty_state()
                    self._key_session = None
                    self._persist()
                self._job["message"] = "Connecting…"
                err = self._connect_ws()
                if err:
                    self._job = {"status": "error", "error": err}
                    self._emit({"type": "error", "error": err})
                    return
                self._refresh_ice()
                result = {"ok": True, "username": username, "fingerprint": resp.json().get("fingerprint")}
                self._job = {"status": "done", "result": result}
                self._emit({"type": "ready"})
            except requests.RequestException as e:
                self._job = {"status": "error", "error": f"Relay offline ({e})"}
                self._emit({"type": "error", "error": str(e)})
            except Exception as e:
                self._job = {"status": "error", "error": str(e)}
                self._emit({"type": "error", "error": str(e)})

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "pending": True}

    def login(self, username, passphrase):
        try:
            username = protocol.normalize_username(username)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        path = _key_path(username)
        if not os.path.exists(path):
            return {"ok": False, "error": "No keyfile for that username on this device"}
        try:
            stored_user, keys, _, state, session = keyfile.load_keyfile(
                path, passphrase, require_encrypted=True
            )
            keys = pq_client.deserialize_keys_from_keyfile(keys)
        except Exception:
            return {"ok": False, "error": "Could not unlock keyfile (wrong passphrase or corrupt file)"}
        if protocol.normalize_username(stored_user) != username:
            return {"ok": False, "error": "Keyfile username mismatch"}
        with self.lock:
            self._session_gen += 1
            self.username = username
            self.keys = keys
            self.passphrase = passphrase
            self._key_session = session
            self.state = state or _empty_state()
            self.state.setdefault("tofu", {})
            self.state.setdefault("chats", {})
            self.state.setdefault("seen", [])
            self.state.setdefault("rejected", [])
            self.state.setdefault("pending_outbox", {})
            self.state.setdefault("pending_membership", {})
            self.call = None
            self._xftp_tx = None
            self._xftp_restore_pending()
        err = self._connect_ws()
        if err:
            return {"ok": False, "error": err}
        self._refresh_ice()
        self._emit({"type": "ready"})
        pending_xftp = None
        if self._xftp_tx:
            pending_xftp = {
                "file_id": self._xftp_tx.get("file_id"),
                "name": self._xftp_tx.get("name"),
                "size": self._xftp_tx.get("size"),
                "received": self._xftp_tx.get("received"),
                "index": self._xftp_tx.get("index"),
                "publication": self._xftp_tx.get("publication"),
                "needs_source": True,
            }
        return {"ok": True, "username": username, "pending_xftp": pending_xftp}

    def migrate_to_pq(self, confirm_token=""):
        """Upgrade classical RSA account to sealed-pq-v1 keeping username (COR-06)."""
        import pq_migrate

        if not (self.username and self.keys and self.passphrase):
            return {"ok": False, "error": "Not signed in"}
        if pq_client.is_pq_keys(self.keys):
            pending = pq_migrate.pending_from_state(self.state)
            if pending:
                return self._finalize_pending_migration()
            return {"ok": False, "error": "Already using sealed-pq-v1"}
        if not isinstance(self.keys, dict) or "rsa" not in self.keys:
            return {"ok": False, "error": "Classical RSA key required to authorize migration"}
        if confirm_token != "MIGRATE":
            return {
                "ok": False,
                "error": "Confirm by passing MIGRATE. Contacts must re-verify your new PQ fingerprint.",
                "code": "confirm",
            }

        def persist():
            self._persist()

        with self.lock:
            try:
                new_keys, pq_fp, _pending = pq_migrate.ensure_pending(
                    username=self.username, classical_keys=self.keys, state=self.state,
                    persist=persist,
                )
            except (OSError, ValueError):
                return {"ok": False, "error": "Cannot validate or save pending migration; no relay update attempted."}
        status, data, detail = pq_migrate.run_migrate_http(
            server_url=SERVER,
            username=self.username,
            classical_keys=self.keys,
            pq_keys=new_keys,
            pq_fp=pq_fp,
        )
        if status == "ok":
            return self._finalize_pending_migration(
                server_fp=(data or {}).get("fingerprint"),
                note=(data or {}).get("note"),
            )
        if status == "already_pq":
            # Must independently verify remote fingerprint — do not trust local expected.
            return self._finalize_pending_migration(server_fp=None, note=detail)
        if status == "conflict":
            return {"ok": False, "error": detail, "code": "conflict"}
        if status == "offline":
            return {
                "ok": False,
                "error": f"Relay offline ({detail}); pending PQ keys retained for retry",
                "code": "pending",
            }
        return {"ok": False, "error": detail, "code": "pending"}

    def _finalize_pending_migration(self, server_fp=None, note=None):
        import pq_migrate

        pending = pq_migrate.pending_from_state(self.state) or {}
        raw_keys = pending.get("pq_keys")
        if not raw_keys:
            return {"ok": False, "error": "No pending migration"}
        new_keys = pq_migrate.load_pending_keys(pending)
        expected = pending.get("target_fingerprint")
        local_fp = pq_client.own_fingerprint(new_keys)
        if expected and local_fp != expected:
            return {
                "ok": False,
                "error": "Pending PQ keys do not match stored target fingerprint",
                "code": "mismatch",
            }
        ok, reason = pq_migrate.verify_remote_matches_pending(
            server_url=SERVER,
            username=self.username,
            expected_fp=expected or local_fp,
            response_fp=server_fp,
        )
        if not ok:
            return {"ok": False, "error": reason, "code": "mismatch"}
        path = _key_path(self.username)
        # Close classical WS before switching keys.
        try:
            if self.ws:
                self.ws.close()
        except Exception:
            pass
        self.online = False
        backup = pq_migrate.finalize_keyfile(
            path=path,
            username=self.username,
            pq_keys=new_keys,
            passphrase=self.passphrase,
            state=self.state,
            session=None,
        )
        with self.lock:
            self.keys = new_keys
            self._key_session = None
            self.state.pop("pending_migration", None)
            # Reload session cache from finalized keyfile write above.
            self._persist()
        err = self._connect_ws()
        if err:
            self._emit({"type": "error", "error": err})
        self._emit({"type": "ready"})
        return {
            "ok": True,
            "username": self.username,
            "fingerprint": expected or local_fp,
            "suite": pq_client.SUITE_PQ,
            "note": note,
            "backup": backup,
        }

    def rotate_pq_identity(self, confirm_token="", scope="both"):
        """Authenticated PQ→PQ rotation of signing and/or KEM keys (COR-05)."""
        import pq_rotate

        if not (self.username and self.keys and self.passphrase):
            return {"ok": False, "error": "Not signed in"}
        if not pq_client.is_pq_keys(self.keys):
            return {
                "ok": False,
                "error": "PQ identity required; migrate classical accounts first",
                "code": "migrate_required",
            }
        try:
            scope = pq_rotate.normalize_scope(scope)
        except ValueError as e:
            return {"ok": False, "error": str(e), "code": "scope"}
        pending = pq_rotate.pending_from_state(self.state)
        if pending and confirm_token != "ROTATE" and confirm_token != "RETRY":
            # Allow finalize/retry of durable pending without re-confirming mint.
            confirm_token = "RETRY"
        if confirm_token not in ("ROTATE", "RETRY"):
            return {
                "ok": False,
                "error": (
                    "Confirm by passing ROTATE. Contacts must re-verify your new "
                    "PQ fingerprint. Lost ML-DSA keys cannot be rotated. "
                    "SIG/both rotation leaves undelivered sender-signed envelopes "
                    "unverifiable under the new directory key."
                ),
                "code": "confirm",
                "fingerprint": self._fp_display(pq_client.own_fingerprint(self.keys)),
                "scope": scope,
            }

        session_gen = self._session_gen
        account = self.username

        def persist():
            if self._session_gen != session_gen or self.username != account:
                raise pq_rotate.PersistFailed("account switched during persist")
            self._persist()

        # Resolve current relay identity_version for stale rejection binding.
        _pubs, remote_fp, remote_ver, fetch_err = pq_rotate.fetch_remote_identity(
            SERVER, self.username
        )
        if self._session_gen != session_gen or self.username != account:
            return {
                "ok": False,
                "error": "Account switched during rotation",
                "code": "stale_session",
            }
        if pending:
            verr = pq_rotate.validate_pending_record(
                pending,
                username=self.username,
                current_keys=self.keys,
                scope=pending.get("scope") or scope,
            )
            if verr:
                return {"ok": False, "error": verr, "code": "pending_invalid"}
            target = pending.get("target_fingerprint")
            if remote_fp and target and protocol.fingerprint_equal(remote_fp, target):
                return self._finalize_pending_rotation(
                    server_fp=remote_fp,
                    note="Rotation already applied on relay; finalized pending keys",
                    session_gen=session_gen,
                    account=account,
                )

        try:
            with self.lock:
                if self._session_gen != session_gen or self.username != account:
                    return {
                        "ok": False,
                        "error": "Account switched during rotation",
                        "code": "stale_session",
                    }
                new_keys, pq_fp, pending = pq_rotate.ensure_pending(
                    username=self.username,
                    current_keys=self.keys,
                    state=self.state,
                    persist=persist,
                    scope=scope if not pending else (pending.get("scope") or scope),
                    expected_identity_version=remote_ver,
                )
        except pq_rotate.PersistFailed as e:
            return {"ok": False, "error": str(e), "code": "persist_failed"}
        except ValueError as e:
            return {"ok": False, "error": str(e), "code": "pending_invalid"}

        expected_ver = pending.get("expected_identity_version")
        if expected_ver is None:
            if remote_ver is None:
                return {
                    "ok": False,
                    "error": fetch_err or "Could not read identity_version for rotation",
                    "code": "pending",
                }
            pending["expected_identity_version"] = int(remote_ver)
            expected_ver = int(remote_ver)
            try:
                persist()
            except Exception as e:
                return {
                    "ok": False,
                    "error": f"Could not persist rotation version: {e}",
                    "code": "persist_failed",
                }

        # Response-loss: remote already shows pending target.
        if remote_fp and protocol.fingerprint_equal(remote_fp, pq_fp):
            return self._finalize_pending_rotation(
                server_fp=remote_fp,
                note="Rotation already applied on relay; finalized pending keys",
                session_gen=session_gen,
                account=account,
            )

        status, data, detail = pq_rotate.run_rotate_http(
            server_url=SERVER,
            username=account,
            old_keys=self.keys,
            new_keys=new_keys,
            scope=pending.get("scope") or scope,
            expected_identity_version=int(expected_ver),
        )
        if self._session_gen != session_gen or self.username != account:
            return {
                "ok": False,
                "error": "Account switched during rotation; pending keys retained for the original account keyfile",
                "code": "stale_session",
            }
        if status == "ok":
            return self._finalize_pending_rotation(
                server_fp=(data or {}).get("fingerprint"),
                note=(data or {}).get("note"),
                session_gen=session_gen,
                account=account,
            )
        if status in ("stale", "conflict", "error", "already"):
            ok, reason = pq_rotate.verify_remote_matches_pending(
                server_url=SERVER,
                username=account,
                expected_fp=pq_fp,
            )
            if self._session_gen != session_gen or self.username != account:
                return {
                    "ok": False,
                    "error": "Account switched during rotation",
                    "code": "stale_session",
                }
            if ok:
                return self._finalize_pending_rotation(
                    server_fp=None,
                    note=detail or "Rotation recovered after relay response loss",
                    session_gen=session_gen,
                    account=account,
                )
            if status == "stale":
                return {"ok": False, "error": detail, "code": "stale"}
            if status == "conflict":
                return {"ok": False, "error": detail, "code": "conflict"}
            return {"ok": False, "error": detail or reason, "code": "pending"}
        if status == "offline":
            return {
                "ok": False,
                "error": f"Relay offline ({detail}); pending rotation keys retained for retry",
                "code": "pending",
                "fingerprint": pq_fp,
            }
        return {"ok": False, "error": detail, "code": "pending"}

    def _finalize_pending_rotation(
        self, server_fp=None, note=None, session_gen=None, account=None
    ):
        import pq_rotate

        if session_gen is not None and self._session_gen != session_gen:
            return {
                "ok": False,
                "error": "Account switched during rotation finalize",
                "code": "stale_session",
            }
        if account is not None and self.username != account:
            return {
                "ok": False,
                "error": "Account switched during rotation finalize",
                "code": "stale_session",
            }
        pending = pq_rotate.pending_from_state(self.state) or {}
        raw_keys = pending.get("pq_keys")
        if not raw_keys:
            return {"ok": False, "error": "No pending rotation"}
        verr = pq_rotate.validate_pending_record(
            pending,
            username=self.username,
            current_keys=self.keys,
            scope=pending.get("scope"),
        )
        if verr:
            return {"ok": False, "error": verr, "code": "pending_invalid"}
        new_keys = pq_rotate.load_pending_keys(pending)
        expected = pending.get("target_fingerprint")
        local_fp = pq_client.own_fingerprint(new_keys)
        if expected and local_fp != expected:
            return {
                "ok": False,
                "error": "Pending PQ keys do not match stored target fingerprint",
                "code": "mismatch",
            }
        ok, reason = pq_rotate.verify_remote_matches_pending(
            server_url=SERVER,
            username=self.username,
            expected_fp=expected or local_fp,
            response_fp=server_fp,
        )
        if not ok:
            return {"ok": False, "error": reason, "code": "mismatch"}
        if session_gen is not None and self._session_gen != session_gen:
            return {
                "ok": False,
                "error": "Account switched during rotation finalize",
                "code": "stale_session",
            }
        path = _key_path(self.username)
        try:
            if self.ws:
                self.ws.close()
        except Exception:
            pass
        self.online = False
        prior_keys = self.keys
        scope = pending.get("scope") or "both"
        with self.lock:
            if session_gen is not None and self._session_gen != session_gen:
                return {
                    "ok": False,
                    "error": "Account switched during rotation finalize",
                    "code": "stale_session",
                }
            pq_rotate.mark_unresolved_ops_after_rotation(self.state)
            if self._xftp_tx and isinstance(self._xftp_tx, dict):
                pub = self._xftp_tx.get("publication") or ""
                if pub not in ("published", "done", "offered"):
                    self._xftp_tx["identity_rotated"] = True
                    self._xftp_tx["status"] = "blocked_identity"
            self.state.pop("pending_rotation", None)
            self.keys = new_keys
            self._key_session = None
        try:
            pq_rotate.finalize_keyfile(
                path=path,
                username=self.username,
                pq_keys=new_keys,
                passphrase=self.passphrase,
                state=self.state,
                session=None,
                prior_keys=prior_keys,
                scope=scope,
            )
        except Exception as e:
            # Restore in-memory pending so retry can continue.
            with self.lock:
                self.keys = prior_keys
                self.state["pending_rotation"] = pending
            return {
                "ok": False,
                "error": f"Finalize persist failed: {e}",
                "code": "persist_failed",
            }
        # Reload durable state written by finalize (historical_pq_open, blocked ops).
        try:
            _u, _k, _, restored, session = keyfile.load_keyfile(
                path, self.passphrase, require_encrypted=True
            )
            with self.lock:
                self.state = restored or self.state
                self._key_session = session
                self.keys = new_keys
        except Exception:
            with self.lock:
                self._persist()
        err = self._connect_ws()
        if err:
            self._emit({"type": "error", "error": err})
        self._emit({"type": "ready"})
        return {
            "ok": True,
            "username": self.username,
            "fingerprint": expected or local_fp,
            "suite": pq_client.SUITE_PQ,
            "scope": scope,
            "note": note,
            "reverify": True,
        }

    def _refresh_ice(self):
        if not (self.username and self.keys):
            self.ice_servers = []
            return
        try:
            auth = self._relay_auth("ice")
            resp = requests.post(urljoin(SERVER, "/ice"), json=auth, timeout=15)
            if resp.status_code != 200:
                self.ice_servers = []
                return
            servers = resp.json().get("iceServers")
            self.ice_servers = _sanitize_ice_servers(servers)
        except Exception:
            self.ice_servers = []

    def _connect_ws(self):
        auth = self._relay_auth("ws")
        auth["type"] = "auth"
        opened = threading.Event()
        fail = []

        def on_open(ws):
            ws.send(json.dumps(auth))

        def on_message(ws, message):
            try:
                data = json.loads(message)
            except json.JSONDecodeError:
                return
            self._on_ws(data, opened, fail)

        def on_error(ws, error):
            fail.append(str(error))
            opened.set()

        def on_close(ws, status, msg):
            self.online = False
            self._emit({"type": "offline"})
            opened.set()

        self.ws = WebSocketApp(WS_URL, on_open=on_open, on_message=on_message, on_error=on_error, on_close=on_close)
        sslopt = {"cert_reqs": ssl.CERT_REQUIRED} if WS_URL.startswith("wss://") else None
        self.ws_thread = threading.Thread(
            target=lambda: self.ws.run_forever(sslopt=sslopt),
            daemon=True,
        )
        self.ws_thread.start()
        if not opened.wait(timeout=8) and not self.online:
            # on_message sets online; wait a bit more for auth ok
            deadline = time.time() + 8
            while time.time() < deadline and not self.online and not fail:
                time.sleep(0.05)
        if fail and not self.online:
            return fail[0]
        if not self.online:
            return "Could not authenticate to the relay. Is the server running?"
        return None

    def _ack_queued(self, message_ids):
        """Acknowledge durable queue ids after local persistence (COR-04)."""
        ids = [int(x) for x in (message_ids or []) if str(x).isdigit() or isinstance(x, int)]
        if not ids:
            return
        if self.ws and self.online:
            try:
                self.ws.send(json.dumps({"type": "ack", "message_ids": ids}))
                return
            except Exception:
                pass
        try:
            params = {"message_ids": ids}
            auth = self._relay_auth("inbox-ack", params=params)
            requests.post(urljoin(SERVER, "/inbox/ack"), json=auth, timeout=15)
        except requests.RequestException:
            pass

    def drain_inbox(self, *, max_pages=50):
        """Paginated HTTP inbox drain — at most one active drain per session."""
        if not self._inbox_drain_lock.acquire(blocking=False):
            return {"ok": True, "drained": 0, "skipped": True}
        gen = self._session_gen
        try:
            after_id = 0
            total = 0
            for _ in range(max_pages):
                if gen != self._session_gen or not self.username:
                    return {"ok": False, "error": "session changed", "drained": total}
                params = {"after_id": int(after_id)}
                auth = self._relay_auth("inbox", params=params)
                try:
                    resp = requests.post(
                        urljoin(SERVER, "/inbox"), json=auth, timeout=30
                    )
                except requests.RequestException:
                    break
                if resp.status_code != 200:
                    break
                body = resp.json()
                msgs = body.get("messages") or []
                ack_ids = []
                deferred = False
                with self.lock:
                    if gen != self._session_gen:
                        return {
                            "ok": False,
                            "error": "session changed",
                            "drained": total,
                        }
                    page_snap = self._clone_state()
                for item in msgs:
                    mid = item.get("id")
                    status = self._ingest(
                        item.get("from"), item.get("payload"), persist=False
                    )
                    if status in ("ok", "duplicate", "reject") and mid is not None:
                        ack_ids.append(mid)
                    elif status in ("retry", "blocked") and mid is not None:
                        deferred = True
                try:
                    with self.lock:
                        if gen != self._session_gen:
                            self._restore_state(page_snap)
                            return {
                                "ok": False,
                                "error": "session changed",
                                "drained": total,
                            }
                        self._persist()
                except Exception:
                    with self.lock:
                        self._restore_state(page_snap)
                    # Do not ack — relay must redeliver; in-memory chat/seen rolled back.
                    return {"ok": False, "error": "persist failed", "drained": total}
                self._ack_queued(ack_ids)
                total += len(ack_ids)
                if not body.get("has_more"):
                    break
                after_id = int(body.get("next_after_id") or after_id)
                if deferred and not msgs:
                    break
            self._emit({"type": "inbox"})
            return {"ok": True, "drained": total}
        finally:
            self._inbox_drain_lock.release()

    def _schedule_inbox_drain(self):
        threading.Thread(target=self.drain_inbox, daemon=True).start()

    def _on_ws(self, data, opened, fail):
        typ = data.get("type")
        if typ == "ok":
            self.online = True
            opened.set()
            if self.state.get("pending_membership"):
                self.retry_pending_membership()
            self._schedule_inbox_drain()
            return
        if typ == "queued":
            ack_ids = []
            with self.lock:
                page_snap = self._clone_state()
            for item in data.get("messages") or []:
                mid = item.get("id")
                status = self._ingest(
                    item.get("from"), item.get("payload"), persist=False
                )
                if mid is not None and status in ("ok", "duplicate", "reject"):
                    ack_ids.append(mid)
            try:
                self._persist()
            except Exception:
                with self.lock:
                    self._restore_state(page_snap)
                self._emit({"type": "inbox"})
                return
            self._ack_queued(ack_ids)
            if data.get("has_more"):
                self._schedule_inbox_drain()
            self._emit({"type": "inbox"})
            return
        if typ == "msg":
            status = self._ingest(data.get("from"), data.get("payload"), persist=True)
            mid = data.get("id")
            if mid is not None and status in ("ok", "duplicate", "reject"):
                self._ack_queued([mid])
            self._emit({"type": "inbox"})
            return
        if typ == "error":
            self._emit({"type": "error", "error": data.get("detail")})
    def _fp_display(self, fp):
        if not fp:
            return fp
        try:
            return protocol.format_fingerprint_display(fp)
        except ValueError:
            return fp

    def lookup(self, username, trust_if_new=True):
        try:
            username = protocol.normalize_username(username)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        if username == self.username:
            return {"ok": False, "error": "That is you"}
        try:
            resp = requests.get(urljoin(SERVER, f"/keys/{username}"), timeout=15)
        except requests.RequestException as e:
            return {"ok": False, "error": f"Relay offline ({e})"}
        if resp.status_code != 200:
            return {"ok": False, "error": "No user with that username"}
        try:
            bundle = resp.json()
        except Exception:
            return {"ok": False, "error": "Invalid identity response"}
        expect = pq_client.SUITE_PQ if pq_client.is_pq_keys(self.keys) else "rsa"
        pubs, fp, err = pq_client.validate_relay_identity_response(
            username, bundle, expect_suite=expect
        )
        if err:
            code = "suite" if "suite" in err.lower() or "expected" in err.lower() else None
            out = {"ok": False, "error": err}
            if code:
                out["code"] = code
            return out
        sig = bundle.get("identity_sig") or pubs.get("signature")
        known = self.state.get("tofu", {}).get(username)
        match = protocol.fingerprint_equal(known, fp) if known else None
        if known and match is False:
            return {
                "ok": False,
                "error": "Safety number changed. This can mean a new device — or an attack. Confirm in person before trusting.",
                "code": "tofu",
                "fingerprint": self._fp_display(fp),
                "fingerprint_full": fp,
                "previous": self._fp_display(known),
                "username": username,
                "public_keys": pubs,
                "identity_sig": sig,
            }
        if trust_if_new or match in (True, "upgrade"):
            self.state.setdefault("tofu", {})[username] = fp
            if match == "upgrade":
                cid = f"dm:{username}"
                if cid in self.state.get("chats", {}):
                    self.state["chats"][cid]["fingerprint"] = fp
            self._persist()
        return {"ok": True, "username": username, "public_keys": pubs, "fingerprint": fp}

    def confirm_key(self, username, *, public_keys=None, fingerprint=None, identity_sig=None):
        """Pin the exact reviewed bundle/fingerprint — never re-fetch (COR-05)."""
        result = self.lookup(username, trust_if_new=False)
        if result.get("code") != "tofu":
            return result
        try:
            username = protocol.normalize_username(username)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        pubs = public_keys if isinstance(public_keys, dict) else result.get("public_keys")
        sig = identity_sig if identity_sig is not None else result.get("identity_sig")
        shown_display = result.get("fingerprint")
        shown_full = result.get("fingerprint_full")
        if not isinstance(pubs, dict) or not sig:
            return {"ok": False, "error": "No reviewed key bundle to confirm"}
        if not pq_client.verify_peer_bundle(username, pubs, sig):
            return {"ok": False, "error": "Identity signature failed"}
        fp = pq_client.peer_fingerprint(pubs)
        display = self._fp_display(fp)
        # Confirmation must apply to the exact material the user reviewed.
        if shown_full and not protocol.fingerprint_equal(shown_full, fp):
            return {"ok": False, "error": "Confirmation fingerprint mismatch"}
        if shown_display and shown_display not in (display, fp):
            return {"ok": False, "error": "Confirmation fingerprint mismatch"}
        if fingerprint is not None:
            if not (
                protocol.fingerprint_equal(fingerprint, fp)
                or fingerprint in (display, fp)
            ):
                return {"ok": False, "error": "Confirmation fingerprint mismatch"}
        self.state.setdefault("tofu", {})[username] = fp
        cid = f"dm:{username}"
        if cid in self.state.get("chats", {}):
            self.state["chats"][cid]["fingerprint"] = fp
        self._persist()
        return {"ok": True, "username": username, "fingerprint": fp, "public_keys": pubs}

    def start_dm(self, username):
        looked = self.lookup(username)
        if not looked.get("ok"):
            return looked
        cid = f"dm:{looked['username']}"
        with self.lock:
            self.state.setdefault("chats", {}).setdefault(cid, {
                "type": "dm",
                "title": looked["username"],
                "members": [self.username, looked["username"]],
                "fingerprint": looked["fingerprint"],
                "messages": [],
                "updated": time.time(),
            })
            self.state["chats"][cid]["fingerprint"] = looked["fingerprint"]
            self.active_chat = cid
            self._persist()
        self._emit({"type": "ready"})
        return {"ok": True, "id": cid}

    def open_chat(self, chat_id):
        if chat_id not in self.state.get("chats", {}):
            return {"ok": False, "error": "No such conversation"}
        self.active_chat = chat_id
        self._emit({"type": "ready"})
        return {"ok": True}

    def _send_envelope(
        self, to_user, plaintext, scheme=None, *, op_key=None, sealed=None, outbox_meta=None
    ):
        """Seal and submit via HTTP so success means durable relay acceptance.

        Live WebSocket push is performed by the relay after accept; local WS
        transmission alone is not treated as acceptance.

        When ``op_key`` / ``sealed`` is provided, retries retransmit the same
        ciphertext so relay idempotency can recognize an already-accepted
        submission after a lost HTTP response.

        On relay accept the pending entry is marked ``accepted`` but not removed;
        callers must finalize local conversation state then clear via
        ``_finalize_outbox_entry``.

        Result codes:
        - ok: relay accepted (or identical prior accept)
        - rejected: definitive refusal for this envelope (do not keep retrying it)
        - migrate_required: classical identity blocked under PQ-required policy
        - retryable: transient (429/507/503) — same sealed envelope may be retried
        - ambiguous: transport failure after submission may or may not have landed
        - offline: could not reach relay before/during submit (treat as retryable sealed)
        """
        blocked = pq_client.require_pq_operational_keys(
            self.keys, context="Message send"
        )
        if blocked:
            return {
                "ok": False,
                "error": blocked,
                "code": pq_client.MIGRATE_REQUIRED,
            }
        looked = self.lookup(to_user)
        if not looked.get("ok"):
            return looked
        recipient = looked["username"]
        payload = sealed
        if payload is None and op_key:
            pending = (self.state.get("pending_outbox") or {}).get(op_key)
            if (
                isinstance(pending, dict)
                and pending.get("recipient") == recipient
                and isinstance(pending.get("payload"), dict)
            ):
                payload = pending["payload"]
        if payload is None:
            payload, err = pq_client.seal_message(
                plaintext,
                sender_keys=self.keys,
                recipient_pubs=looked["public_keys"],
                sender=self.username,
                recipient=recipient,
            )
            if err:
                return {"ok": False, "error": err}
            if op_key:
                # Durable-before-transmit: admit + persist sealed ciphertext
                # before any network submission. Fail closed on persist error.
                with self.lock:
                    if not self._remember_outbox(
                        op_key, recipient, payload, meta=outbox_meta
                    ):
                        return {
                            "ok": False,
                            "error": (
                                "Outgoing pending capacity reached; "
                                "resolve or cancel existing operations "
                                f"(limit {MAX_PENDING_OUTBOX} entries / "
                                f"{MAX_PENDING_OUTBOX_BYTES} sealed bytes)."
                            ),
                            "code": "outbox_full",
                        }
                    try:
                        self._persist()
                    except Exception as e:
                        self._clear_outbox(op_key)
                        return {
                            "ok": False,
                            "error": f"Failed to persist outgoing envelope: {e}",
                            "code": "persist_failed",
                        }
        elif op_key and outbox_meta:
            with self.lock:
                entry = (self.state.get("pending_outbox") or {}).get(op_key)
                if isinstance(entry, dict):
                    for k, v in outbox_meta.items():
                        if v is not None and k not in (
                            "payload",
                            "recipient",
                            "nbytes",
                        ):
                            entry[k] = v
        ack_nonce = pq_client.envelope_replay_id(payload)
        try:
            resp = requests.post(
                urljoin(SERVER, "/send"),
                json={
                    "sender": self.username,
                    "recipient": recipient,
                    "payload": payload,
                },
                timeout=180,
            )
        except requests.RequestException as e:
            if op_key:
                with self.lock:
                    self._remember_outbox(op_key, recipient, payload)
            return {
                "ok": False,
                "error": str(e),
                "code": "ambiguous",
                "payload": payload,
                "nonce": ack_nonce,
            }
        if resp.status_code == 200:
            mid = None
            try:
                mid = resp.json().get("id")
            except Exception:
                pass
            if op_key:
                # Mark accepted but keep the entry until the caller durably
                # finalizes local conversation state (then clears).
                with self.lock:
                    box = self.state.setdefault("pending_outbox", {})
                    entry = box.get(op_key)
                    if isinstance(entry, dict):
                        entry["status"] = "accepted"
                        if mid is not None:
                            entry["relay_id"] = mid
                    else:
                        self._remember_outbox(op_key, recipient, payload)
                        entry = box.get(op_key)
                        if isinstance(entry, dict):
                            entry["status"] = "accepted"
                            if mid is not None:
                                entry["relay_id"] = mid
                    try:
                        self._persist()
                    except Exception:
                        pass
            return {"ok": True, "nonce": ack_nonce, "id": mid, "payload": payload}
        detail = _http_error(resp)
        if resp.status_code in (429, 503, 507):
            if op_key:
                with self.lock:
                    box = self.state.get("pending_outbox") or {}
                    if op_key in box and isinstance(box[op_key], dict):
                        box[op_key]["status"] = "retryable"
                    else:
                        self._remember_outbox(op_key, recipient, payload)
            return {
                "ok": False,
                "error": detail,
                "code": "retryable",
                "payload": payload,
                "nonce": ack_nonce,
            }
        # Definitive rejection for this ciphertext — drop pending retry of it.
        if op_key:
            with self.lock:
                self._clear_outbox(op_key)
                try:
                    self._persist()
                except Exception:
                    pass
        return {
            "ok": False,
            "error": detail,
            "code": "rejected",
            "payload": payload,
            "nonce": ack_nonce,
        }

    def send(self, text, scheme="rsa"):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        scheme = self._suite_label()
        text = (text or "").strip()
        if not text:
            return {"ok": False, "error": "Message cannot be empty"}
        chat_id = self.active_chat
        if not chat_id or chat_id not in self.state["chats"]:
            return {"ok": False, "error": "Pick a conversation first"}
        chat = self.state["chats"][chat_id]
        if chat["type"] == "dm":
            other = [m for m in chat["members"] if m != self.username][0]
            packed = protocol.pack_direct(text)
            op_key = f"dm:{chat_id}:{get_random_bytes(8).hex()}"
            meta = {"chat_id": chat_id, "kind": "message", "preview": text}
            result = self._send_envelope(
                other, packed, scheme, op_key=op_key, outbox_meta=meta
            )
            if not result.get("ok"):
                return result
            with self.lock:
                self._finalize_outbox_entry(op_key)
                self._persist()
            self._emit({"type": "ready"})
            return {"ok": True}
        # group: fan-out 1:1 envelopes; relay never sees a group object
        if chat.get("left"):
            return {"ok": False, "error": "You are no longer a member of this group"}
        members = [m for m in chat["members"] if m != self.username]
        epoch = int(chat.get("membership_epoch") or 1)
        packed = protocol.pack_group(
            chat["group_id"],
            chat["title"],
            chat["members"],
            text,
            event="message",
            membership_epoch=epoch,
        )
        send_id = get_random_bytes(8).hex()
        done = []
        pending = list(members)
        # Persist complete group operation *before* any recipient submission.
        with self.lock:
            self.state.setdefault("pending_group_ops", {})[send_id] = {
                "op_id": send_id,
                "chat_id": chat_id,
                "kind": "message",
                "epoch": epoch,
                "packed": packed,
                "preview": text,
                "pending": list(pending),
                "done": list(done),
                "status": "fanout",
            }
            try:
                self._persist()
            except Exception as e:
                self.state.get("pending_group_ops", {}).pop(send_id, None)
                return {
                    "ok": False,
                    "error": f"Failed to persist group operation: {e}",
                    "code": "persist_failed",
                }
        while pending:
            member = pending[0]
            op_key = f"gmsg:{chat_id}:{send_id}:{member}"
            result = self._send_envelope(
                member,
                packed,
                scheme,
                op_key=op_key,
                outbox_meta={
                    "chat_id": chat_id,
                    "kind": "message",
                    "group_op_id": send_id,
                },
            )
            if not result.get("ok"):
                with self.lock:
                    op = (self.state.get("pending_group_ops") or {}).get(send_id)
                    if isinstance(op, dict):
                        op["pending"] = list(pending)
                        op["done"] = list(done)
                        op["status"] = "partial"
                    self._persist()
                return {
                    "ok": False,
                    "error": f"Could not reach @{member}: {result.get('error')}",
                    "code": result.get("code") or "partial",
                    "op_id": send_id,
                    "pending": list(pending),
                    "done": list(done),
                }
            with self.lock:
                self._finalize_outbox_entry(op_key)
            done.append(member)
            pending = pending[1:]
            with self.lock:
                op = (self.state.get("pending_group_ops") or {}).get(send_id)
                if isinstance(op, dict):
                    op["pending"] = list(pending)
                    op["done"] = list(done)
                    self._persist()
        with self.lock:
            self.state.get("pending_group_ops", {}).pop(send_id, None)
            self._append_local(chat_id, self.username, text, scheme)
            self._persist()
        self._emit({"type": "ready"})
        return {"ok": True, "op_id": send_id}

    def send_file(self, name, data_b64, mime="", scheme="rsa"):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        scheme = self._suite_label()
        chat_id = self.active_chat
        if not chat_id or chat_id not in self.state["chats"]:
            return {"ok": False, "error": "Pick a conversation first"}
        try:
            data = base64.b64decode(data_b64 or "", validate=True)
        except (ValueError, TypeError):
            return {"ok": False, "error": "Could not read the file"}
        try:
            fields = protocol.file_fields(name, data, mime)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        # Durable inline path must fit the pending-outbox sealed budget.
        if fields["size"] > MAX_INLINE_DURABLE_FILE_BYTES:
            return {
                "ok": False,
                "error": (
                    f"File too large for inline durable send "
                    f"(max {_size_label(MAX_INLINE_DURABLE_FILE_BYTES)}); "
                    f"use large-file transfer."
                ),
                "code": "use_xftp",
                "max_inline": MAX_INLINE_DURABLE_FILE_BYTES,
            }
        est = estimate_inline_file_outbox_bytes(fields["size"])
        remaining = MAX_PENDING_OUTBOX_BYTES - self._outbox_total_bytes()
        if est > remaining:
            return {
                "ok": False,
                "error": (
                    "Pending outbox lacks capacity for this inline attachment; "
                    "resolve pending operations or use large-file transfer."
                ),
                "code": "use_xftp" if remaining < est else "outbox_full",
                "max_inline": MAX_INLINE_DURABLE_FILE_BYTES,
                "outbox_remaining": max(0, remaining),
            }
        chat = self.state["chats"][chat_id]
        extra = {"file": {k: fields[k] for k in ("name", "mime", "size", "sha256")}}
        preview = f"📎 {fields['name']} ({_size_label(fields['size'])})"
        send_id = get_random_bytes(8).hex()
        file_meta = {
            "chat_id": chat_id,
            "kind": "file",
            "preview": preview,
            "sha256": fields["sha256"],
            "file_name": fields["name"],
            "mime": fields["mime"],
            "size": fields["size"],
        }
        if chat["type"] == "dm":
            other = [m for m in chat["members"] if m != self.username][0]
            packed = protocol.pack_file(name, data, mime)
            op_key = f"file:{chat_id}:{send_id}:{other}"
            result = self._send_envelope(
                other, packed, scheme, op_key=op_key, outbox_meta=file_meta
            )
            if not result.get("ok"):
                return result
            with self.lock:
                self._store_blob(fields["sha256"], data)
                self._finalize_outbox_entry(op_key)
                self._persist()
        else:
            if chat.get("left"):
                return {"ok": False, "error": "You are no longer a member of this group"}
            members = [m for m in chat["members"] if m != self.username]
            epoch = int(chat.get("membership_epoch") or 1)
            packed = protocol.pack_group(
                chat["group_id"],
                chat["title"],
                chat["members"],
                fields["name"],
                event="file",
                file={"name": name, "data": data, "mime": mime},
                membership_epoch=epoch,
            )
            done = []
            pending = list(members)
            with self.lock:
                self.state.setdefault("pending_group_ops", {})[send_id] = {
                    "op_id": send_id,
                    "chat_id": chat_id,
                    "kind": "file",
                    "epoch": epoch,
                    "packed": packed,
                    "preview": preview,
                    "pending": list(pending),
                    "done": list(done),
                    "sha256": fields["sha256"],
                    "file_name": fields["name"],
                    "mime": fields["mime"],
                    "size": fields["size"],
                    "status": "fanout",
                }
                try:
                    self._persist()
                except Exception as e:
                    self.state.get("pending_group_ops", {}).pop(send_id, None)
                    return {
                        "ok": False,
                        "error": f"Failed to persist group file operation: {e}",
                        "code": "persist_failed",
                    }
            while pending:
                member = pending[0]
                op_key = f"file:{chat_id}:{send_id}:{member}"
                child_meta = dict(file_meta)
                child_meta["group_op_id"] = send_id
                result = self._send_envelope(
                    member, packed, scheme, op_key=op_key, outbox_meta=child_meta
                )
                if not result.get("ok"):
                    with self.lock:
                        op = (self.state.get("pending_group_ops") or {}).get(send_id)
                        if isinstance(op, dict):
                            op["pending"] = list(pending)
                            op["done"] = list(done)
                            op["status"] = "partial"
                        self._persist()
                    return {
                        "ok": False,
                        "error": f"Could not reach @{member}: {result.get('error')}",
                        "code": result.get("code") or "partial",
                        "op_id": send_id,
                    }
                with self.lock:
                    self._finalize_outbox_entry(op_key)
                done.append(member)
                pending = pending[1:]
                with self.lock:
                    op = (self.state.get("pending_group_ops") or {}).get(send_id)
                    if isinstance(op, dict):
                        op["pending"] = list(pending)
                        op["done"] = list(done)
                        self._persist()
            with self.lock:
                self.state.get("pending_group_ops", {}).pop(send_id, None)
                self._store_blob(fields["sha256"], data)
                self._append_local(chat_id, self.username, preview, scheme, extra)
                self._persist()
        self._emit({"type": "ready"})
        return {"ok": True, "sha256": fields["sha256"]}

    def _xftp_url(self, file_id, index):
        return urljoin(SERVER, f"/xftp/{file_id}/{index}")

    def xftp_begin(self, name, size, mime=""):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        chat_id = self.active_chat
        if not chat_id or chat_id not in self.state.get("chats", {}):
            return {"ok": False, "error": "Pick a conversation first"}
        try:
            size = int(size)
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid file size"}
        if size <= 0:
            return {"ok": False, "error": "Empty file"}
        if size > protocol.MAX_XFTP_BYTES:
            return {"ok": False, "error": "Attachment too large (max 4 GB)"}
        # Do not delete relay content for a prior transfer whose offer may
        # already be accepted or still pending publication.
        prior = self._xftp_tx
        if prior and prior.get("publication") in (
            "offer_pending",
            "offer_ambiguous",
            "offer_partial",
            "published",
        ):
            return {
                "ok": False,
                "error": (
                    "A previous large-file offer is still pending publication "
                    "or was already published. Retry or cancel that transfer "
                    "before starting another."
                ),
                "code": "xftp_offer_pending",
                "prior_file_id": prior.get("file_id"),
            }
        self._xftp_abort(delete_remote=True)
        chunk_size = protocol.choose_xftp_chunk_size(size)
        n_chunks = protocol.xftp_chunk_count(size, chunk_size)
        auth = self._relay_auth(
            "xftp-create",
            params={"chunk_size": chunk_size, "n_chunks": n_chunks},
        )
        try:
            resp = requests.post(urljoin(SERVER, "/xftp/create"), json=auth, timeout=30)
        except requests.RequestException as e:
            return {"ok": False, "error": str(e)}
        if resp.status_code != 200:
            return {"ok": False, "error": _http_error(resp)}
        info = resp.json()
        self._xftp_tx = {
            "chat_id": chat_id,
            "name": protocol.sanitize_filename(name),
            "mime": protocol.sanitize_mime(mime),
            "size": size,
            "chunk_size": info["chunk_size"],
            "n_chunks": info["n_chunks"],
            "file_id": info["file_id"],
            "put_secret": info["put_secret"],
            "get_secret": info["get_secret"],
            "expires": info["expires"],
            "key": get_random_bytes(32),
            "hasher": SHA256.new(),
            "buf": bytearray(),
            "index": 0,
            "received": 0,  # source bytes ingested into hasher + buffer
            "accepted_offset": 0,  # source bytes covered by accepted chunks
            "publication": "uploading",
            "suite": protocol.XFTP_SUITE_V2,
            "needs_source": False,
            "completed_manifest": None,
            "record_version": 2,
        }
        try:
            self._xftp_persist_state()
        except Exception as e:
            self._xftp_abort(delete_remote=True, clear_local=True)
            return {
                "ok": False,
                "error": f"Failed to persist transfer state: {e}",
                "code": "persist_failed",
            }
        return {
            "ok": True,
            "id": info["file_id"],
            "slice": protocol.XFTP_PUSH_SLICE,
            "n_chunks": n_chunks,
            "chunk_size": chunk_size,
        }

    def _xftp_serialize_pending_cipher(self, pending):
        out = {}
        plain_hashes = {}
        for k, v in (pending or {}).items():
            if k == "_plain_hash":
                for idx, digest in (v or {}).items():
                    if isinstance(digest, (bytes, bytearray)):
                        plain_hashes[str(idx)] = bytes(digest).hex()
                continue
            if isinstance(v, (bytes, bytearray)):
                out[str(k)] = base64.b64encode(bytes(v)).decode("ascii")
        if plain_hashes:
            out["_plain_hash"] = plain_hashes
        return out

    def _xftp_deserialize_pending_cipher(self, stored):
        """Rebuild pending ciphertext map; fail closed on malformed entries."""
        if not stored:
            return {}
        if not isinstance(stored, dict):
            raise ValueError("corrupt pending_cipher")
        pending = {}
        plain_hashes = {}
        for k, v in stored.items():
            if k == "_plain_hash":
                if not isinstance(v, dict):
                    raise ValueError("corrupt pending plain hashes")
                for idx, hx in v.items():
                    digest = bytes.fromhex(hx)
                    if len(digest) != 32:
                        raise ValueError("pending plain digest length invalid")
                    plain_hashes[int(idx)] = digest
                continue
            ct = base64.b64decode(v, validate=True)
            if not ct:
                raise ValueError("empty pending ciphertext")
            pending[int(k)] = ct
        cipher_idxs = [idx for idx in pending if idx != "_plain_hash"]
        # Any pending ciphertext requires a matching plaintext digest map.
        if cipher_idxs and not plain_hashes:
            raise ValueError("pending ciphertext missing plain digest map")
        for idx in cipher_idxs:
            if idx not in plain_hashes:
                raise ValueError("pending ciphertext missing plain digest")
        if plain_hashes:
            pending["_plain_hash"] = plain_hashes
            for idx in plain_hashes:
                if idx not in cipher_idxs:
                    raise ValueError("orphan pending plain digest")
        return pending

    def _xftp_record_from_tx(self, tx):
        """Serializable transfer record for encrypted keyfile state."""
        hasher_digest = tx.get("hasher_digest")
        if not hasher_digest and tx.get("hasher") is not None:
            hasher_digest = tx["hasher"].digest().hex()
        manifest = tx.get("completed_manifest")
        return {
            "record_version": int(tx.get("record_version") or 2),
            "chat_id": tx.get("chat_id"),
            "name": tx.get("name"),
            "mime": tx.get("mime"),
            "size": int(tx.get("size") or 0),
            "chunk_size": int(tx.get("chunk_size") or 0),
            "n_chunks": int(tx.get("n_chunks") or 0),
            "file_id": tx.get("file_id"),
            "put_secret": tx.get("put_secret"),
            "get_secret": tx.get("get_secret"),
            "expires": tx.get("expires"),
            "key_hex": bytes(tx["key"]).hex() if tx.get("key") is not None else None,
            "hasher_digest": hasher_digest,
            "buf_b64": base64.b64encode(bytes(tx.get("buf") or b"")).decode("ascii"),
            "index": int(tx.get("index") or 0),
            "received": int(tx.get("received") or 0),
            "accepted_offset": int(tx.get("accepted_offset") or 0),
            "publication": tx.get("publication") or "uploading",
            "offer_id": tx.get("offer_id"),
            "suite": tx.get("suite") or protocol.XFTP_SUITE_V2,
            "pending_cipher": self._xftp_serialize_pending_cipher(
                tx.get("pending_cipher")
            ),
            "needs_source": bool(tx.get("needs_source")),
            "completed_manifest": dict(manifest) if isinstance(manifest, dict) else None,
        }

    def _xftp_persist_state(self):
        """Durably record in-flight XFTP upload metadata (encrypted via keyfile)."""
        state = getattr(self, "state", None)
        if not isinstance(state, dict):
            return
        # Skip when unlocked account context is missing (narrow unit fixtures).
        if not (getattr(self, "username", None) and getattr(self, "passphrase", None)):
            return
        lock = getattr(self, "lock", None)

        def _write():
            if not self._xftp_tx:
                if self.state.get("pending_xftp_upload") is not None:
                    self.state["pending_xftp_upload"] = None
                    self._persist()
                return
            self.state["pending_xftp_upload"] = self._xftp_record_from_tx(self._xftp_tx)
            self._persist()

        if lock is not None:
            with lock:
                _write()
        else:
            _write()

    def _xftp_restore_pending(self):
        """Rebuild in-memory transfer from encrypted state after restart.

        Incomplete uploads require streaming source rebind before further
        plaintext is accepted. Completed uploads with an authenticated
        manifest may retry publication without rebinding the source.
        """
        rec = self.state.get("pending_xftp_upload")
        if not isinstance(rec, dict) or not rec.get("file_id"):
            self._xftp_tx = None
            return
        try:
            key = bytes.fromhex(rec["key_hex"])
            if len(key) != 32:
                raise ValueError("bad key")
            size = int(rec.get("size") or 0)
            chunk_size = int(rec.get("chunk_size") or 0)
            n_chunks = int(rec.get("n_chunks") or 0)
            index = int(rec.get("index") or 0)
            received = int(rec.get("received") or 0)
            accepted = int(rec.get("accepted_offset") or 0)
            if size <= 0 or chunk_size <= 0 or n_chunks <= 0:
                raise ValueError("bad sizes")
            if index < 0 or index > n_chunks:
                raise ValueError("bad index")
            if received < 0 or received > size:
                raise ValueError("bad received")
            if accepted < 0 or accepted > received:
                raise ValueError("bad accepted_offset")
            suite = rec.get("suite") or protocol.XFTP_SUITE_V2
            if suite not in protocol.XFTP_SUITES_SUPPORTED:
                raise ValueError("unsupported suite")
            buf = bytearray(base64.b64decode(rec.get("buf_b64") or "", validate=True))
            if accepted + len(buf) != received and rec.get("publication") == "uploading":
                # Allow legacy records without accepted_offset by deriving it.
                if "accepted_offset" not in rec:
                    accepted = max(0, received - len(buf))
                else:
                    raise ValueError("accepted/buffer/received inconsistent")
            pending = self._xftp_deserialize_pending_cipher(rec.get("pending_cipher"))
            pending_idxs = [k for k in pending if k != "_plain_hash"]
            if len(pending_idxs) > 1:
                raise ValueError("unexpected additional pending chunks")
            if pending_idxs:
                pidx = pending_idxs[0]
                if pidx != index:
                    raise ValueError("pending ciphertext index mismatch")
                wire = chunk_size + protocol.XFTP_TAG_LEN
                if len(pending[pidx]) != wire:
                    raise ValueError("pending ciphertext length invalid")
            manifest = rec.get("completed_manifest")
            if manifest is not None and not isinstance(manifest, dict):
                raise ValueError("bad completed_manifest")
            if isinstance(manifest, dict):
                digest = manifest.get("sha256")
                if not isinstance(digest, str) or len(digest) != 64:
                    raise ValueError("invalid completed manifest digest")
                try:
                    bytes.fromhex(digest)
                except ValueError as exc:
                    raise ValueError("invalid completed manifest digest") from exc
                empty_sha = SHA256.new().hexdigest()
                if digest == empty_sha and size > 0:
                    raise ValueError("invalid completed manifest digest")
                if int(manifest.get("size") or -1) != size:
                    raise ValueError("manifest size mismatch")
                if int(manifest.get("chunk_size") or -1) != chunk_size:
                    raise ValueError("manifest chunk_size mismatch")
                if int(manifest.get("n_chunks") or -1) != n_chunks:
                    raise ValueError("manifest n_chunks mismatch")
                if manifest.get("file_id") not in (None, rec.get("file_id")):
                    raise ValueError("manifest file_id mismatch")
                pub_state = rec.get("publication") or "uploading"
                if pub_state in (
                    "upload_complete",
                    "offer_pending",
                    "offer_ambiguous",
                    "offer_partial",
                    "published",
                ):
                    if index != n_chunks or accepted != size:
                        raise ValueError("completed transfer progress inconsistent")
            elif (rec.get("publication") or "") in (
                "upload_complete",
                "offer_pending",
                "offer_ambiguous",
                "offer_partial",
                "published",
            ):
                raise ValueError("publication state missing completed manifest")
        except (KeyError, ValueError, TypeError) as e:
            # Keep durable record for user inspection; do not continue unsafely.
            self._xftp_tx = {
                "file_id": rec.get("file_id"),
                "publication": "unrecoverable",
                "needs_source": False,
                "restore_error": str(e),
                "size": rec.get("size"),
                "name": rec.get("name"),
            }
            return
        pub = rec.get("publication") or "uploading"
        publish_ready = pub in (
            "upload_complete",
            "offer_pending",
            "offer_ambiguous",
            "offer_partial",
            "published",
        )
        self._xftp_tx = {
            "chat_id": rec.get("chat_id"),
            "name": rec.get("name"),
            "mime": rec.get("mime"),
            "size": size,
            "chunk_size": chunk_size,
            "n_chunks": n_chunks,
            "file_id": rec.get("file_id"),
            "put_secret": rec.get("put_secret"),
            "get_secret": rec.get("get_secret"),
            "expires": rec.get("expires"),
            "key": key,
            "hasher": SHA256.new(),  # rebound via streaming rebind when needed
            "hasher_digest": rec.get("hasher_digest"),
            "buf": buf,
            "index": index,
            "received": received,
            "accepted_offset": accepted,
            "publication": pub,
            "offer_id": rec.get("offer_id"),
            "suite": suite,
            "pending_cipher": pending,
            "completed_manifest": dict(manifest) if isinstance(manifest, dict) else None,
            "needs_source": not publish_ready,
            "record_version": int(rec.get("record_version") or 2),
        }

    def list_pending_xftp(self):
        """Operational metadata only — never return file keys or tokens."""
        tx = self._xftp_tx
        rec = self.state.get("pending_xftp_upload") if isinstance(
            self.state.get("pending_xftp_upload"), dict
        ) else None
        src = tx or rec
        if not src:
            return {"ok": True, "items": []}
        pub = src.get("publication")
        has_manifest = bool(
            (tx or {}).get("completed_manifest")
            if tx
            else (isinstance(rec, dict) and rec.get("completed_manifest"))
        )
        if pub == "unrecoverable":
            resume = "unrecoverable"
        elif pub in (
            "upload_complete",
            "offer_pending",
            "offer_ambiguous",
            "offer_partial",
        ) or has_manifest:
            resume = "publish"
        elif int(src.get("received") or 0) == 0:
            resume = "upload_from_zero"
        else:
            resume = "rebind"
        needs_source = bool((tx or {}).get("needs_source")) if tx else (resume == "rebind")
        return {
            "ok": True,
            "items": [
                {
                    "file_id": src.get("file_id"),
                    "name": src.get("name"),
                    "size": src.get("size"),
                    "received": src.get("received"),
                    "accepted_offset": src.get("accepted_offset"),
                    "index": src.get("index"),
                    "n_chunks": src.get("n_chunks"),
                    "publication": pub,
                    "chat_id": src.get("chat_id"),
                    "needs_source": needs_source,
                    "resume": resume,
                    "rebind_slice": protocol.XFTP_PUSH_SLICE,
                    "expires": src.get("expires"),
                }
            ],
        }

    def xftp_rebind_begin(self, file_id, source_size=None):
        """Start bounded streaming verification of the original source prefix."""
        tx = self._xftp_tx
        if not tx or tx.get("file_id") != file_id:
            return {"ok": False, "error": "No matching pending transfer"}
        if tx.get("publication") == "unrecoverable":
            return {
                "ok": False,
                "error": tx.get("restore_error") or "unrecoverable",
                "code": "unrecoverable",
            }
        if tx.get("publication") in (
            "upload_complete",
            "offer_pending",
            "offer_ambiguous",
            "offer_partial",
            "published",
        ) or tx.get("completed_manifest"):
            tx["needs_source"] = False
            return {
                "ok": True,
                "file_id": file_id,
                "resume": "publish",
                "done": True,
            }
        try:
            announced = int(source_size) if source_size is not None else int(tx["size"])
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid source size"}
        if announced != int(tx["size"]):
            return {
                "ok": False,
                "error": "Source size does not match the pending transfer",
                "code": "source_mismatch",
            }
        target = int(tx.get("received") or 0)
        if target == 0:
            tx["hasher"] = SHA256.new()
            tx["hasher_digest"] = tx["hasher"].digest().hex()
            tx["needs_source"] = False
            tx.pop("_rebind", None)
            try:
                self._xftp_persist_state()
            except Exception as e:
                return {"ok": False, "error": str(e), "code": "persist_failed"}
            return {
                "ok": True,
                "file_id": file_id,
                "resume": "upload_from_zero",
                "done": True,
                "received": 0,
                "slice": protocol.XFTP_PUSH_SLICE,
            }
        tx["_rebind"] = {
            "offset": 0,
            "target": target,
            "hasher": SHA256.new(),
        }
        return {
            "ok": True,
            "file_id": file_id,
            "resume": "rebind",
            "done": False,
            "offset": 0,
            "target": target,
            "slice": protocol.XFTP_PUSH_SLICE,
        }

    def xftp_rebind_push(self, file_id, data_b64):
        """Feed the next bounded source slice for streaming prefix verification."""
        tx = self._xftp_tx
        if not tx or tx.get("file_id") != file_id:
            return {"ok": False, "error": "No matching pending transfer"}
        rb = tx.get("_rebind")
        if not isinstance(rb, dict) or rb.get("hasher") is None:
            return {"ok": False, "error": "Rebind not started", "code": "needs_rebind_begin"}
        max_decoded = protocol.XFTP_PUSH_SLICE * 2
        # Reject oversized Base64 *before* allocating the decoded buffer.
        max_b64 = ((max_decoded + 2) // 3) * 4 + 8
        if not isinstance(data_b64, str):
            return {"ok": False, "error": "Could not read source slice"}
        if len(data_b64) > max_b64:
            return {
                "ok": False,
                "error": "Source rebind slice too large",
                "code": "slice_too_large",
            }
        try:
            data = base64.b64decode(data_b64 or "", validate=True)
        except (ValueError, TypeError):
            return {"ok": False, "error": "Could not read source slice"}
        remain = int(rb["target"]) - int(rb["offset"])
        if len(data) > remain:
            return {
                "ok": False,
                "error": "Source slice exceeds remaining rebind length",
                "code": "source_mismatch",
            }
        if len(data) > max_decoded:
            return {
                "ok": False,
                "error": "Source rebind slice too large",
                "code": "slice_too_large",
            }
        rb["hasher"].update(data)
        rb["offset"] = int(rb["offset"]) + len(data)
        done = rb["offset"] >= rb["target"]
        out = {
            "ok": True,
            "offset": rb["offset"],
            "target": rb["target"],
            "done": done,
            "pct": int(100 * rb["offset"] / rb["target"]) if rb["target"] else 100,
        }
        return out

    def xftp_rebind_finish(self, file_id):
        """Complete streaming rebind and unlock further xftp_push calls."""
        tx = self._xftp_tx
        if not tx or tx.get("file_id") != file_id:
            return {"ok": False, "error": "No matching pending transfer"}
        rb = tx.get("_rebind")
        if not isinstance(rb, dict) or rb.get("hasher") is None:
            return {"ok": False, "error": "Rebind not started", "code": "needs_rebind_begin"}
        if int(rb.get("offset") or 0) != int(rb.get("target") or -1):
            return {
                "ok": False,
                "error": "Incomplete source rebind",
                "code": "incomplete_rebind",
            }
        digest = rb["hasher"].digest().hex()
        expected = tx.get("hasher_digest")
        target = int(rb.get("target") or 0)
        # Nonempty restored prefixes require a valid expected commitment.
        if target > 0:
            if not isinstance(expected, str) or len(expected) != 64:
                tx.pop("_rebind", None)
                return {
                    "ok": False,
                    "error": "Missing expected source digest for rebind",
                    "code": "missing_source_digest",
                }
            try:
                bytes.fromhex(expected)
            except ValueError:
                tx.pop("_rebind", None)
                return {
                    "ok": False,
                    "error": "Invalid expected source digest for rebind",
                    "code": "missing_source_digest",
                }
            if not hmac.compare_digest(digest, expected):
                tx.pop("_rebind", None)
                return {
                    "ok": False,
                    "error": "Source content no longer matches the pending transfer",
                    "code": "source_modified",
                }
        elif expected and not hmac.compare_digest(digest, expected):
            tx.pop("_rebind", None)
            return {
                "ok": False,
                "error": "Source content no longer matches the pending transfer",
                "code": "source_modified",
            }
        tx["hasher"] = rb["hasher"]
        tx["hasher_digest"] = digest
        tx["needs_source"] = False
        tx.pop("_rebind", None)
        try:
            self._xftp_persist_state()
        except Exception as e:
            return {"ok": False, "error": str(e), "code": "persist_failed"}
        return {
            "ok": True,
            "file_id": file_id,
            "resume": "upload",
            "received": tx.get("received"),
            "accepted_offset": tx.get("accepted_offset"),
            "index": tx.get("index"),
            "slice": protocol.XFTP_PUSH_SLICE,
        }

    def xftp_resume(self, file_id, source_b64_prefix=None, source_size=None):
        """Compatibility helper — prefer streaming ``xftp_rebind_*`` APIs.

        Bulk base64 prefixes are rejected above one rebind slice to prevent
        multi-gigabyte bridge transfers. Zero-prefix publish/upload_from_zero
        modes remain supported.
        """
        begin = self.xftp_rebind_begin(file_id, source_size)
        if not begin.get("ok"):
            return begin
        if begin.get("done"):
            return begin
        if not source_b64_prefix:
            return {
                "ok": False,
                "error": "Use streaming xftp_rebind_push for nonzero prefixes",
                "code": "needs_streaming_rebind",
                "resume": "rebind",
                "target": begin.get("target"),
                "slice": begin.get("slice"),
            }
        max_decoded = protocol.XFTP_PUSH_SLICE
        max_b64 = ((max_decoded + 2) // 3) * 4 + 8
        if not isinstance(source_b64_prefix, str):
            return {"ok": False, "error": "Could not read source prefix"}
        if len(source_b64_prefix) > max_b64:
            return {
                "ok": False,
                "error": "Source prefix too large for single-shot resume; use streaming rebind",
                "code": "needs_streaming_rebind",
                "target": begin.get("target"),
                "slice": protocol.XFTP_PUSH_SLICE,
            }
        try:
            prefix = base64.b64decode(source_b64_prefix, validate=True)
        except (ValueError, TypeError):
            return {"ok": False, "error": "Could not read source prefix"}
        if len(prefix) > max_decoded:
            return {
                "ok": False,
                "error": "Source prefix too large for single-shot resume; use streaming rebind",
                "code": "needs_streaming_rebind",
                "target": begin.get("target"),
                "slice": protocol.XFTP_PUSH_SLICE,
            }
        pushed = self.xftp_rebind_push(
            file_id, base64.b64encode(prefix).decode("ascii")
        )
        if not pushed.get("ok"):
            return pushed
        if not pushed.get("done"):
            return {
                "ok": False,
                "error": "Incomplete single-shot rebind",
                "code": "needs_streaming_rebind",
            }
        return self.xftp_rebind_finish(file_id)

    def cancel_pending_xftp(self, file_id, *, revoke_remote=False):
        """Cancel local pending transfer bookkeeping.

        ``revoke_remote`` deletes relay content only when no offer may already
        reference it. Local cancellation never recalls distributed credentials.
        """
        tx = self._xftp_tx
        if not tx or tx.get("file_id") != file_id:
            rec = self.state.get("pending_xftp_upload")
            if isinstance(rec, dict) and rec.get("file_id") == file_id:
                self.state["pending_xftp_upload"] = None
                try:
                    self._persist()
                except Exception as e:
                    return {"ok": False, "error": str(e), "code": "persist_failed"}
                return {"ok": True, "cancelled": file_id, "remote": "unknown"}
            return {"ok": False, "error": "Unknown pending transfer"}
        pub = tx.get("publication")
        protect = pub in (
            "upload_complete",
            "offer_pending",
            "offer_ambiguous",
            "offer_partial",
            "published",
        )
        self._xftp_abort(
            delete_remote=bool(revoke_remote) and not protect,
            clear_local=True,
        )
        self.state["pending_xftp_upload"] = None
        try:
            self._persist()
        except Exception as e:
            return {"ok": False, "error": str(e), "code": "persist_failed"}
        return {
            "ok": True,
            "cancelled": file_id,
            "remote": "retained" if protect else ("deleted" if revoke_remote else "local_only"),
            "note": (
                "Uploaded content retained because an offer may already reference it."
                if protect
                else None
            ),
        }

    def _xftp_abort(self, *, delete_remote=True, clear_local=True):
        """Abandon the in-progress upload session.

        Never delete relay content once upload is complete or an offer may
        already reference it.
        """
        tx = self._xftp_tx
        if not tx:
            return
        pub = tx.get("publication")
        protect = pub in (
            "upload_complete",
            "offer_pending",
            "offer_ambiguous",
            "offer_partial",
            "published",
        )
        if protect:
            delete_remote = False
        if clear_local:
            self._xftp_tx = None
            if self.state.get("pending_xftp_upload") is not None and not protect:
                self.state["pending_xftp_upload"] = None
                try:
                    self._persist()
                except Exception:
                    pass
        if not delete_remote:
            return
        try:
            requests.delete(
                urljoin(SERVER, f"/xftp/{tx['file_id']}"),
                headers={"X-Sealed-Put": tx["put_secret"]},
                timeout=15,
            )
        except Exception:
            pass

    def _xftp_retry_commit_pending(self, file_id):
        """Retransmit pending ciphertext after relay-accept/local-commit failure.

        Does not ingest new source bytes. Uses the buffered plaintext head and
        exact pending ciphertext (nonce-safe identical retransmission).
        Final padded chunks may have ``len(buf) < chunk_size``; padding is
        reconstructed only for AEAD plaintext verification and is not counted
        as source progress (``buf_consume`` remains the unpadded length).
        """
        tx = self._xftp_tx
        if not tx or tx.get("file_id") != file_id:
            return {"ok": False, "error": "No large-file upload in progress"}
        if tx.get("publication") != "relay_accepted_commit_pending":
            return {"ok": False, "error": "No commit-pending transfer", "code": "invalid_state"}
        lock = tx.setdefault("_lock", threading.Lock())
        if not lock.acquire(blocking=False):
            return {"ok": False, "error": "Upload already in progress", "code": "busy"}
        try:
            chunk_size = int(tx["chunk_size"])
            buf = tx.get("buf")
            pending = tx.get("pending_cipher") or {}
            index = int(tx.get("index") or 0)
            if index not in pending or not isinstance(buf, (bytes, bytearray)) or not buf:
                return {
                    "ok": False,
                    "error": "Commit-pending transfer missing buffered plaintext or ciphertext",
                    "code": "unrecoverable",
                }
            if len(buf) > chunk_size:
                return {
                    "ok": False,
                    "error": "Commit-pending buffer longer than chunk size",
                    "code": "unrecoverable",
                }
            # Full chunks: buf == chunk_size. Final padded: buf < chunk_size.
            source_len = len(buf)
            if source_len < chunk_size:
                plain = bytes(buf) + (b"\x00" * (chunk_size - source_len))
            else:
                plain = bytes(buf[:chunk_size])
            try:
                self._xftp_put_plain(plain, buf_consume=source_len)
            except _XftpPersistError as e:
                return {
                    "ok": False,
                    "error": str(e),
                    "code": "persist_failed",
                    "recoverable": True,
                    "file_id": file_id,
                    "index": tx.get("index"),
                    "accepted_offset": tx.get("accepted_offset"),
                    "received": tx.get("received"),
                }
            except Exception as e:
                return {"ok": False, "error": str(e), "code": "aborted"}
            if tx.get("publication") == "relay_accepted_commit_pending":
                tx["publication"] = "uploading"
            else:
                tx["publication"] = tx.get("publication") or "uploading"
            try:
                self._xftp_persist_state()
            except Exception as e:
                return {
                    "ok": False,
                    "error": f"Commit succeeded but persist failed: {e}",
                    "code": "persist_failed",
                    "recoverable": True,
                }
            return {
                "ok": True,
                "resumed": True,
                "file_id": file_id,
                "index": tx.get("index"),
                "accepted_offset": tx.get("accepted_offset"),
                "received": tx.get("received"),
                "pct": int(100 * tx["received"] / tx["size"]) if tx["size"] else 100,
            }
        finally:
            lock.release()

    def _xftp_put_plain(self, plain, *, buf_consume=None):
        """Seal once per index; retries retransmit the same ciphertext (nonce safety).

        On relay acceptance, atomically advances ``index``, ``accepted_offset``,
        consumes ``buf_consume`` bytes from the front of ``buf``, clears pending
        ciphertext for this index, and persists a single consistent record.
        Never persists an advanced index while the same plaintext remains at the
        head of the input buffer.
        """
        tx = self._xftp_tx
        index = tx["index"]
        buf = tx.get("buf")
        if buf_consume is None:
            # Live push always passes buf_consume. Narrow unit fixtures may omit
            # it; only auto-consume when the buffer already holds this plaintext.
            if (
                isinstance(buf, (bytes, bytearray))
                and len(buf) >= len(plain)
                and bytes(buf[: len(plain)]) == plain
            ):
                consume = len(plain)
            else:
                consume = 0
        else:
            consume = int(buf_consume)
            if consume < 0 or not isinstance(buf, (bytes, bytearray)) or consume > len(buf):
                raise RuntimeError("XFTP buffer shorter than consumed chunk")
        pending = tx.setdefault("pending_cipher", {})
        if index in pending:
            blob = pending[index]
            if pending.get("_plain_hash", {}).get(index) is not None:
                expected = pending["_plain_hash"][index]
                actual = SHA256.new(plain).digest()
                if not hmac.compare_digest(expected, actual):
                    raise RuntimeError(
                        "Source chunk changed under an in-flight key/nonce; abort transfer"
                    )
        else:
            blob = protocol.xftp_seal_chunk(
                plain,
                tx["key"],
                index,
                file_id=tx["file_id"],
                suite=tx.get("suite") or protocol.XFTP_SUITE_V2,
            )
            pending[index] = blob
            pending.setdefault("_plain_hash", {})[index] = SHA256.new(plain).digest()
            # Persist exact ciphertext before the put can become ambiguous.
            # Index/buf are NOT advanced yet.
            self._xftp_persist_state()
        last_err = None
        for attempt in range(5):
            try:
                resp = requests.put(
                    self._xftp_url(tx["file_id"], index),
                    headers={"X-Sealed-Put": tx["put_secret"]},
                    data=blob,
                    timeout=180,
                )
            except requests.RequestException as e:
                last_err = e
                time.sleep(min(2 ** attempt, 8))
                continue
            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                try:
                    delay = float(retry_after) if retry_after else 2 ** attempt
                except ValueError:
                    delay = 2 ** attempt
                time.sleep(min(max(delay, 0.5), 30))
                continue
            if resp.status_code != 200:
                raise RuntimeError(_http_error(resp))
            # Snapshot pre-commit state. Relay has accepted this ciphertext;
            # if local persistence fails, restore the prior consistent view and
            # keep the exact pending ciphertext for safe retransmission.
            pre_index = int(tx["index"])
            pre_offset = int(tx.get("accepted_offset") or 0)
            pre_buf = bytes(tx["buf"]) if isinstance(tx.get("buf"), (bytes, bytearray)) else b""
            pre_digest = tx.get("hasher_digest")
            pending.pop(index, None)
            if "_plain_hash" in pending:
                pending["_plain_hash"].pop(index, None)
            if isinstance(tx.get("buf"), (bytes, bytearray)) and consume:
                del tx["buf"][:consume]
            tx["index"] = index + 1
            n_chunks = int(tx.get("n_chunks") or 0)
            chunk_size = int(tx.get("chunk_size") or 0)
            if n_chunks and tx["index"] >= n_chunks:
                tx["accepted_offset"] = int(tx.get("size") or 0)
            elif chunk_size:
                tx["accepted_offset"] = int(tx["index"]) * chunk_size
            if tx.get("hasher") is not None:
                tx["hasher_digest"] = tx["hasher"].digest().hex()
            try:
                self._xftp_persist_state()
            except Exception as e:
                # Roll back in-memory progress; restore pending ciphertext so a
                # later retry retransmits the same sealed bytes (nonce safety).
                pending[index] = blob
                pending.setdefault("_plain_hash", {})[index] = SHA256.new(plain).digest()
                tx["index"] = pre_index
                tx["accepted_offset"] = pre_offset
                tx["buf"] = bytearray(pre_buf)
                if pre_digest is not None:
                    tx["hasher_digest"] = pre_digest
                tx["publication"] = "relay_accepted_commit_pending"
                try:
                    # Best-effort: keep pending ciphertext durable under prior index.
                    self._xftp_persist_state()
                except Exception:
                    pass
                raise _XftpPersistError(
                    f"Relay accepted chunk {index} but local commit failed: {e}"
                ) from e
            if tx.get("publication") == "relay_accepted_commit_pending":
                tx["publication"] = "uploading"
            return
        raise RuntimeError(f"XFTP upload failed after retries ({last_err})")

    def xftp_push(self, file_id, data_b64):
        """Append plaintext and upload complete chunks.

        On exhausted put retries the transfer is aborted (fresh file_id/key
        required). Callers must not retry the same slice after abort — that
        would double-append hasher/received state. In-transfer chunk retries
        reuse pending ciphertext via `_xftp_put_plain` only.

        Each accepted chunk commits index + buffer consumption + accepted
        offset in one durable record. Persistence failure after relay
        acceptance does **not** abort a recoverable transfer.
        """
        tx = self._xftp_tx
        if not tx or tx["file_id"] != file_id:
            return {"ok": False, "error": "No large-file upload in progress"}
        if tx.get("publication") == "unrecoverable":
            return {
                "ok": False,
                "error": tx.get("restore_error") or "Transfer state unrecoverable",
                "code": "unrecoverable",
            }
        if tx.get("needs_source"):
            return {
                "ok": False,
                "error": "Rebind the original source file before continuing this transfer",
                "code": "needs_source",
                "received": tx.get("received"),
                "accepted_offset": tx.get("accepted_offset"),
            }
        if tx.get("publication") == "relay_accepted_commit_pending":
            # Do not consume the caller's new source slice. Frontend must call
            # xftp_reconcile_commit, then retry the same slice if needed.
            return {
                "ok": False,
                "error": "Prior chunk commit pending reconciliation",
                "code": "commit_pending",
                "needs_reconcile": True,
                "consumed": 0,
                "recoverable": True,
                "file_id": file_id,
                "index": tx.get("index"),
                "accepted_offset": tx.get("accepted_offset"),
                "received": tx.get("received"),
            }
        lock = tx.setdefault("_lock", threading.Lock())
        if not lock.acquire(blocking=False):
            return {"ok": False, "error": "Upload already in progress", "code": "busy"}
        try:
            max_decoded = protocol.XFTP_PUSH_SLICE * 2
            max_b64 = ((max_decoded + 2) // 3) * 4 + 8
            if not isinstance(data_b64, str):
                return {"ok": False, "error": "Could not read the file"}
            if len(data_b64) > max_b64:
                return {
                    "ok": False,
                    "error": "Upload slice too large",
                    "code": "slice_too_large",
                }
            try:
                data = base64.b64decode(data_b64 or "", validate=True)
            except (ValueError, TypeError):
                return {"ok": False, "error": "Could not read the file"}
            if len(data) > max_decoded:
                return {
                    "ok": False,
                    "error": "Upload slice too large",
                    "code": "slice_too_large",
                }
            if tx["received"] + len(data) > tx["size"]:
                return {"ok": False, "error": "File was larger than announced"}
            tx["hasher"].update(data)
            tx["received"] += len(data)
            tx["buf"].extend(data)
            tx["hasher_digest"] = tx["hasher"].digest().hex()
            try:
                while len(tx["buf"]) >= tx["chunk_size"]:
                    block = bytes(tx["buf"][: tx["chunk_size"]])
                    self._xftp_put_plain(block, buf_consume=tx["chunk_size"])
            except _XftpPersistError as e:
                # Relay may already hold the chunk; do not abort/delete remote.
                return {
                    "ok": False,
                    "error": str(e),
                    "code": "persist_failed",
                    "recoverable": True,
                    "file_id": file_id,
                    "index": tx.get("index"),
                    "accepted_offset": tx.get("accepted_offset"),
                    "received": tx.get("received"),
                }
            except Exception as e:
                try:
                    self._xftp_persist_state()
                except Exception:
                    pass
                self._xftp_abort()
                return {"ok": False, "error": str(e), "code": "aborted"}
            try:
                self._xftp_persist_state()
            except Exception as e:
                return {
                    "ok": False,
                    "error": f"Upload progressed but persist failed: {e}",
                    "code": "persist_failed",
                    "pct": int(100 * tx["received"] / tx["size"]) if tx["size"] else 100,
                }
            pct = int(100 * tx["received"] / tx["size"]) if tx["size"] else 100
            return {
                "ok": True,
                "pct": pct,
                "received": tx["received"],
                "accepted_offset": tx.get("accepted_offset"),
                "index": tx["index"],
                "consumed": len(data),
            }
        finally:
            lock.release()

    def xftp_reconcile_commit(self, file_id):
        """Explicit commit reconciliation — does not consume new source input."""
        out = self._xftp_retry_commit_pending(file_id)
        if out.get("ok"):
            out["reconciled"] = True
            out["consumed"] = 0
        return out

    def _xftp_ensure_completed_manifest(self, tx):
        """Freeze immutable completed-file digest after all chunks are accepted."""
        existing = tx.get("completed_manifest")
        if isinstance(existing, dict) and existing.get("sha256"):
            return existing
        if tx.get("hasher") is None and tx.get("hasher_digest"):
            digest = tx["hasher_digest"]
        elif tx.get("hasher") is not None:
            digest = tx["hasher"].hexdigest()
        else:
            raise RuntimeError("Completed upload missing integrity digest")
        if digest == SHA256.new().hexdigest() and int(tx.get("size") or 0) > 0:
            raise RuntimeError("Refusing empty hasher digest for non-empty completed upload")
        manifest = {
            "sha256": digest,
            "size": int(tx["size"]),
            "chunk_size": int(tx["chunk_size"]),
            "n_chunks": int(tx["n_chunks"]),
            "file_id": tx["file_id"],
            "name": tx["name"],
            "mime": tx["mime"],
            "suite": tx.get("suite") or protocol.XFTP_SUITE_V2,
            "expires": tx.get("expires"),
        }
        tx["completed_manifest"] = manifest
        tx["hasher_digest"] = digest
        return manifest

    def xftp_finish(self, file_id):
        tx = self._xftp_tx
        if not tx or tx["file_id"] != file_id:
            return {"ok": False, "error": "No large-file upload in progress"}
        if tx.get("publication") == "unrecoverable":
            return {
                "ok": False,
                "error": tx.get("restore_error") or "Transfer state unrecoverable",
                "code": "unrecoverable",
            }
        # Idempotent: if offer already published under this transfer, do not
        # mint a new logical offer_id.
        if tx.get("publication") == "published" and tx.get("offer_id"):
            return {"ok": True, "file_id": file_id, "offer_id": tx["offer_id"]}
        try:
            published = False
            # Resume path: upload already complete with frozen manifest.
            if tx.get("publication") in (
                "upload_complete",
                "offer_pending",
                "offer_ambiguous",
                "offer_partial",
            ) and isinstance(tx.get("completed_manifest"), dict):
                pass
            else:
                if tx.get("needs_source"):
                    return {
                        "ok": False,
                        "error": "Rebind source before finishing this transfer",
                        "code": "needs_source",
                    }
                if tx["received"] != tx["size"]:
                    self._xftp_abort(delete_remote=True)
                    return {"ok": False, "error": "File upload was incomplete"}
                if tx["buf"]:
                    raw_len = len(tx["buf"])
                    pad = tx["chunk_size"] - raw_len
                    last = bytes(tx["buf"]) + (b"\x00" * pad)
                    try:
                        self._xftp_put_plain(last, buf_consume=raw_len)
                    except _XftpPersistError as e:
                        return {
                            "ok": False,
                            "error": str(e),
                            "code": "persist_failed",
                            "recoverable": True,
                            "file_id": file_id,
                        }
                if tx["index"] != tx["n_chunks"]:
                    self._xftp_abort(delete_remote=True)
                    return {"ok": False, "error": "Chunk count mismatch"}
                # Upload complete — freeze manifest before any offer submit.
                self._xftp_ensure_completed_manifest(tx)
                tx["publication"] = "upload_complete"
                self._xftp_persist_state()

            manifest = self._xftp_ensure_completed_manifest(tx)
            offer = {
                "name": manifest["name"],
                "mime": manifest["mime"],
                "size": manifest["size"],
                "chunk_size": manifest["chunk_size"],
                "n_chunks": manifest["n_chunks"],
                "sha256": manifest["sha256"],
                "file_id": manifest["file_id"],
                "get_secret": tx["get_secret"],
                "key": tx["key"].hex(),
                "expires": tx.get("expires") or manifest.get("expires"),
                "xftp_suite": manifest.get("suite") or protocol.XFTP_SUITE_V2,
            }
            chat = self.state["chats"][tx["chat_id"]]
            extra = {"xftp": dict(offer)}
            preview = f"📦 {offer['name']} ({_size_label(offer['size'])}) · large file"
            offer_id = tx.get("offer_id") or get_random_bytes(8).hex()
            tx["offer_id"] = offer_id
            tx["offer"] = offer
            tx["publication"] = "offer_pending"
            # Persist offer identity before network publication can be accepted.
            self._xftp_persist_state()
            xftp_meta = {
                "chat_id": tx["chat_id"],
                "kind": "xftp",
                "preview": preview,
            }
            if chat["type"] == "dm":
                other = [m for m in chat["members"] if m != self.username][0]
                packed = protocol.pack_xftp(offer)
                op_key = f"xftp:{tx['chat_id']}:{offer_id}:{other}"
                result = self._send_envelope(
                    other,
                    packed,
                    self._suite_label(),
                    op_key=op_key,
                    outbox_meta={**xftp_meta, "preview": preview},
                )
                # Stash offer fields on the outbox entry for finalize.
                with self.lock:
                    entry = (self.state.get("pending_outbox") or {}).get(op_key)
                    if isinstance(entry, dict):
                        entry["xftp_offer"] = dict(offer)
                if not result.get("ok"):
                    code = result.get("code")
                    tx["publication"] = (
                        "offer_ambiguous" if code == "ambiguous" else "offer_pending"
                    )
                    try:
                        self._xftp_persist_state()
                    except Exception:
                        pass
                    # Keep _xftp_tx so a later begin does not delete content.
                    return result
                with self.lock:
                    # XFTP finalize needs the offer attached to the local message.
                    entry = (self.state.get("pending_outbox") or {}).get(op_key)
                    if isinstance(entry, dict) and not entry.get("local_finalized"):
                        self._append_local(
                            tx["chat_id"],
                            self.username,
                            preview,
                            self._suite_label(),
                            {"xftp": dict(offer)},
                        )
                        entry["local_finalized"] = True
                    self._clear_outbox(op_key)
                    self._persist()
            else:
                if chat.get("left"):
                    tx["publication"] = "offer_pending"
                    try:
                        self._xftp_persist_state()
                    except Exception:
                        pass
                    return {
                        "ok": False,
                        "error": "You are no longer a member of this group",
                        "code": "stale_membership",
                    }
                # Create the logical publication operation exactly once.
                # Re-invoking finish must preserve prior recipient progress.
                with self.lock:
                    existing_op = (self.state.get("pending_group_ops") or {}).get(
                        offer_id
                    )
                if isinstance(existing_op, dict) and existing_op.get("kind") == "xftp":
                    if existing_op.get("file_id") not in (None, offer["file_id"]):
                        return {
                            "ok": False,
                            "error": "Existing publication operation conflicts with this transfer",
                            "code": "publication_conflict",
                            "op_id": offer_id,
                        }
                    packed = existing_op.get("packed")
                    if not isinstance(packed, dict):
                        return {
                            "ok": False,
                            "error": "Publication operation missing sealed payload",
                            "code": "publication_corrupt",
                            "op_id": offer_id,
                        }
                    pending = list(existing_op.get("pending") or [])
                    done = list(existing_op.get("done") or [])
                    epoch = int(existing_op.get("epoch") or 1)
                    # Do not rebuild from current membership / reset done→pending.
                else:
                    epoch = int(chat.get("membership_epoch") or 1)
                    packed = protocol.pack_group(
                        chat["group_id"],
                        chat["title"],
                        chat["members"],
                        offer["name"],
                        event="xftp",
                        xftp=offer,
                        membership_epoch=epoch,
                    )
                    members = [m for m in chat["members"] if m != self.username]
                    pending = list(members)
                    done = []
                    with self.lock:
                        self.state.setdefault("pending_group_ops", {})[offer_id] = {
                            "op_id": offer_id,
                            "chat_id": tx["chat_id"],
                            "kind": "xftp",
                            "epoch": epoch,
                            "packed": packed,
                            "preview": preview,
                            "pending": list(pending),
                            "done": list(done),
                            "file_id": offer["file_id"],
                            "xftp": dict(offer),
                            "status": "fanout",
                        }
                        try:
                            self._persist()
                        except Exception as e:
                            self.state.get("pending_group_ops", {}).pop(offer_id, None)
                            tx["publication"] = "offer_pending"
                            return {
                                "ok": False,
                                "error": f"Failed to persist XFTP offer: {e}",
                                "code": "persist_failed",
                            }
                while pending:
                    member = pending[0]
                    op_key = f"xftp:{tx['chat_id']}:{offer_id}:{member}"
                    child = dict(xftp_meta)
                    child["group_op_id"] = offer_id
                    child["epoch"] = epoch
                    result = self._send_envelope(
                        member,
                        packed,
                        self._suite_label(),
                        op_key=op_key,
                        outbox_meta=child,
                    )
                    if not result.get("ok"):
                        with self.lock:
                            op = (self.state.get("pending_group_ops") or {}).get(offer_id)
                            if isinstance(op, dict):
                                op["pending"] = list(pending)
                                op["done"] = list(done)
                                op["status"] = "partial"
                            self._persist()
                        tx["publication"] = "offer_partial"
                        return {
                            "ok": False,
                            "error": f"Could not reach @{member}: {result.get('error')}",
                            "code": result.get("code") or "partial",
                            "op_id": offer_id,
                        }
                    with self.lock:
                        self._finalize_outbox_entry(op_key)
                    done.append(member)
                    pending = pending[1:]
                    with self.lock:
                        op = (self.state.get("pending_group_ops") or {}).get(offer_id)
                        if isinstance(op, dict):
                            op["pending"] = list(pending)
                            op["done"] = list(done)
                            self._persist()
                with self.lock:
                    self.state.get("pending_group_ops", {}).pop(offer_id, None)
                    self._append_local(
                        tx["chat_id"], self.username, preview, self._suite_label(), extra
                    )
                    self._persist()
            published = True
            tx["publication"] = "published"
            with self.lock:
                self.state["pending_xftp_upload"] = None
                try:
                    self._persist()
                except Exception:
                    pass
            self._emit({"type": "ready"})
            self._xftp_tx = None
            return {"ok": True, "file_id": offer["file_id"], "offer_id": offer_id}
        except Exception as e:
            if published:
                self._xftp_tx = None
                with self.lock:
                    self.state["pending_xftp_upload"] = None
            else:
                # Upload may be complete — retain remote + local session.
                if self._xftp_tx is not None:
                    self._xftp_tx["publication"] = (
                        self._xftp_tx.get("publication") or "offer_ambiguous"
                    )
                    try:
                        self._xftp_persist_state()
                    except Exception:
                        pass
                self._xftp_abort(delete_remote=False, clear_local=False)
            return {"ok": False, "error": str(e)}

    def _xftp_dl_dir(self):
        path = os.path.join(DATA_DIR, f"{self.username}.xftp_dl")
        os.makedirs(path, mode=0o700, exist_ok=True)
        return path

    def _xftp_find_offer(self, file_id):
        for chat in self.state.get("chats", {}).values():
            for msg in chat.get("messages", []):
                info = msg.get("xftp") or {}
                if info.get("file_id") == file_id:
                    return info
        return None

    def _xftp_dl_records(self):
        box = self.state.setdefault("pending_xftp_downloads", {})
        if not isinstance(box, dict):
            self.state["pending_xftp_downloads"] = {}
            return self.state["pending_xftp_downloads"]
        return box

    def _xftp_dl_lock_for(self, download_id):
        """Process-local locks — never stored in the encrypted keyfile."""
        locks = getattr(self, "_xftp_dl_locks", None)
        if locks is None:
            self._xftp_dl_locks = {}
            locks = self._xftp_dl_locks
        return locks.setdefault(download_id, threading.Lock())

    def _xftp_dl_persist(self):
        if not (getattr(self, "username", None) and getattr(self, "passphrase", None)):
            return
        with self.lock:
            # Strip non-serializable runtime fields before AEAD persistence.
            box = self.state.get("pending_xftp_downloads")
            if isinstance(box, dict):
                for rec in box.values():
                    if isinstance(rec, dict):
                        rec.pop("_lock", None)
            self._persist()

    def _xftp_dl_open_partial(self, partial_path, *, resume):
        """Open partial plaintext with exclusive create or validated resume."""
        flags = os.O_RDWR
        if resume:
            if not os.path.isfile(partial_path):
                raise RuntimeError("Partial download missing")
            fd = os.open(partial_path, flags)
        else:
            flags |= os.O_CREAT | os.O_EXCL
            fd = os.open(partial_path, flags, 0o600)
        return fd

    def _xftp_dl_stream_sha256(self, path):
        """Bounded-memory SHA-256 of a file; returns (size, hex digest)."""
        written = 0
        hasher = SHA256.new()
        with open(path, "rb") as f:
            while True:
                block = f.read(1024 * 1024)
                if not block:
                    break
                hasher.update(block)
                written += len(block)
        return written, hasher.hexdigest()

    def _xftp_dl_verify_partial(self, partial_path, expected_written, expected_sha_prefix=None):
        """Stream-verify retained partial output; return (written, hasher)."""
        if int(expected_written) > 0:
            if not isinstance(expected_sha_prefix, str) or len(expected_sha_prefix) != 64:
                raise RuntimeError("Missing saved partial integrity digest")
            try:
                bytes.fromhex(expected_sha_prefix)
            except ValueError as exc:
                raise RuntimeError("Invalid saved partial integrity digest") from exc
        written = 0
        hasher = SHA256.new()
        flags = os.O_RDONLY
        # Prefer no-follow where available so verification opens the same inode.
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(partial_path, flags | nofollow)
        try:
            with os.fdopen(fd, "rb") as f:
                fd = -1
                while True:
                    block = f.read(1024 * 1024)
                    if not block:
                        break
                    hasher.update(block)
                    written += len(block)
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if written != int(expected_written):
            raise RuntimeError(
                f"Partial download size mismatch ({written} != {expected_written})"
            )
        if expected_sha_prefix and not hmac.compare_digest(
            hasher.hexdigest(), expected_sha_prefix
        ):
            raise RuntimeError("Partial download content no longer matches saved digest")
        return written, hasher

    def _xftp_dl_publish_destination(self, partial, path, expected_size, expected_sha256):
        """Publish verified partial to destination without unsafe overwrite."""
        parent = os.path.dirname(path) or "."
        try:
            _move_no_clobber(partial, path)
        except OSError as e:
            if getattr(e, "errno", None) != errno.EXDEV:
                raise
            # Cross-filesystem: exclusive temp on the destination volume.
            fd, tmp_dest = tempfile.mkstemp(
                prefix=".sealed-final-", suffix=".tmp", dir=parent
            )
            try:
                with os.fdopen(fd, "wb") as dst, open(partial, "rb") as src:
                    while True:
                        block = src.read(1024 * 1024)
                        if not block:
                            break
                        dst.write(block)
                    dst.flush()
                    os.fsync(dst.fileno())
                size, digest = self._xftp_dl_stream_sha256(tmp_dest)
                if size != int(expected_size) or not hmac.compare_digest(
                    digest, expected_sha256
                ):
                    raise RuntimeError("Cross-filesystem finalization digest mismatch")
                _move_no_clobber(tmp_dest, path)
                tmp_dest = None
                try:
                    os.unlink(partial)
                except OSError:
                    pass
            finally:
                if tmp_dest is not None:
                    try:
                        os.unlink(tmp_dest)
                    except OSError:
                        pass
        # Both the private partial and mkstemp copy are created owner-only.
        return path

    def list_pending_downloads(self):
        """Operational download metadata only — never keys or access tokens."""
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        items = []
        for dl_id, rec in list(self._xftp_dl_records().items()):
            if not isinstance(rec, dict):
                continue
            items.append(
                {
                    "download_id": dl_id,
                    "file_id": rec.get("file_id"),
                    "name": rec.get("name"),
                    "size": rec.get("size"),
                    "written": rec.get("written"),
                    "next_index": rec.get("next_index"),
                    "n_chunks": rec.get("n_chunks"),
                    "destination": rec.get("destination"),
                    "status": rec.get("status"),
                    "expires": rec.get("expires"),
                }
            )
        return {"ok": True, "items": items}

    def cancel_xftp_download(self, download_id, *, delete_partial=True):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        box = self._xftp_dl_records()
        rec = box.get(download_id)
        if not isinstance(rec, dict):
            return {"ok": False, "error": "Unknown download"}
        # Persist cancellation before deleting the only recoverable partial.
        rec["status"] = "cancelled"
        rec["cancel_delete_partial"] = bool(delete_partial)
        try:
            self._xftp_dl_persist()
        except Exception as e:
            return {"ok": False, "error": str(e), "code": "persist_failed"}
        box.pop(download_id, None)
        try:
            self._xftp_dl_persist()
        except Exception as e:
            # Record removal failed — keep cancelled marker + partial for recovery.
            box[download_id] = rec
            return {
                "ok": False,
                "error": str(e),
                "code": "persist_failed",
                "partial_retained": True,
            }
        if delete_partial:
            partial = rec.get("partial_path")
            if isinstance(partial, str):
                try:
                    os.unlink(partial)
                except OSError:
                    pass
        return {"ok": True, "cancelled": download_id}

    def download_xftp(self, file_id, *, destination=None, download_id=None, resume=False):
        """Download an XFTP offer with durable restart-resume support.

        Partial plaintext is kept under the account download directory with
        exclusive creation and 0600 permissions. Progress advances only after
        authenticated decryption and durable local write. Secrets stay in the
        encrypted keyfile and are never returned to the frontend.
        """
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        box = self._xftp_dl_records()
        rec = None
        if download_id and download_id in box:
            rec = box[download_id]
            resume = True
        elif resume:
            for did, candidate in box.items():
                if isinstance(candidate, dict) and candidate.get("file_id") == file_id:
                    rec = candidate
                    download_id = did
                    break
        if resume and isinstance(rec, dict):
            parsed = {
                "file_id": rec["file_id"],
                "name": rec["name"],
                "size": int(rec["size"]),
                "chunk_size": int(rec["chunk_size"]),
                "n_chunks": int(rec["n_chunks"]),
                "sha256": rec["sha256"],
                "key": rec["key_hex"],
                "get_secret": rec["get_secret"],
                "expires": rec.get("expires"),
                "xftp_suite": rec.get("suite") or protocol.XFTP_SUITE_V2,
            }
            path = rec.get("destination")
            if destination:
                path = os.path.abspath(os.path.expanduser(str(destination)))
            if not path:
                return {"ok": False, "error": "Missing download destination"}
        else:
            offer = self._xftp_find_offer(file_id)
            parsed = protocol._xftp_offer_fields(offer or {})
            if not parsed:
                return {"ok": False, "error": "Unknown large file"}
            if destination:
                path = os.path.abspath(os.path.expanduser(str(destination)))
                cancelled = False
            else:
                path, cancelled = self._pick_save_path(parsed["name"])
            if cancelled or not path:
                return {"ok": False, "cancelled": True, "error": "Save cancelled"}
            path = os.path.abspath(os.path.expanduser(str(path)))
            # Same-file pending download must resume — do not mint a parallel record.
            for did, existing in box.items():
                if (
                    isinstance(existing, dict)
                    and existing.get("file_id") == file_id
                    and existing.get("status") != "cancelled"
                ):
                    return {
                        "ok": False,
                        "error": "A download for this file is already pending; resume it",
                        "code": "download_already_pending",
                        "download_id": did,
                        "recoverable": True,
                    }
            if len(box) >= MAX_PENDING_XFTP_DOWNLOADS:
                return {
                    "ok": False,
                    "error": "Too many pending downloads",
                    "code": "download_limit",
                }
            download_id = get_random_bytes(8).hex()
            rec = {
                "download_id": download_id,
                "account": self.username,
                "file_id": parsed["file_id"],
                "name": parsed["name"],
                "size": parsed["size"],
                "chunk_size": parsed["chunk_size"],
                "n_chunks": parsed["n_chunks"],
                "sha256": parsed["sha256"],
                "key_hex": parsed["key"],
                "get_secret": parsed["get_secret"],
                "expires": parsed.get("expires"),
                "suite": parsed.get("xftp_suite") or protocol.XFTP_SUITE_V2,
                "destination": path,
                "partial_path": os.path.join(self._xftp_dl_dir(), f"{download_id}.partial"),
                "next_index": 0,
                "written": 0,
                "prefix_sha256": SHA256.new().hexdigest(),
                "status": "downloading",
                "record_version": 1,
            }
            box[download_id] = rec
            try:
                self._xftp_dl_persist()
            except Exception as e:
                box.pop(download_id, None)
                return {"ok": False, "error": str(e), "code": "persist_failed"}

        if rec.get("account") and rec.get("account") != self.username:
            return {"ok": False, "error": "Download belongs to another account"}
        if rec.get("status") == "cancelled":
            return {"ok": False, "error": "Download was cancelled", "code": "cancelled"}

        parent = os.path.dirname(path)
        if not parent or not os.path.isdir(parent):
            return {"ok": False, "error": "That folder does not exist"}
        # Destination safety: never overwrite an unexpected existing file.
        if os.path.lexists(path):
            if os.path.islink(path):
                return {
                    "ok": False,
                    "error": "Destination path is a symlink; choose another path",
                    "code": "unsafe_destination",
                }
            if resume and rec.get("destination") == path and os.path.isfile(path):
                # Recovered completion requires size AND authenticated digest.
                try:
                    size, digest = self._xftp_dl_stream_sha256(path)
                except OSError as e:
                    return {
                        "ok": False,
                        "error": f"Cannot verify existing destination: {e}",
                        "code": "destination_unreadable",
                        "download_id": download_id,
                        "recoverable": True,
                    }
                if size == int(parsed["size"]) and hmac.compare_digest(
                    digest, parsed["sha256"]
                ):
                    box.pop(download_id, None)
                    try:
                        self._xftp_dl_persist()
                    except Exception as e:
                        # Keep record until cleanup is durable.
                        box[download_id] = rec
                        return {
                            "ok": False,
                            "error": f"Verified complete but cleanup persist failed: {e}",
                            "code": "persist_failed",
                            "path": path,
                            "already_complete": True,
                        }
                    return {"ok": True, "path": path, "already_complete": True}
                # Same-size unrelated/corrupt file — preserve it; pick another path
                # and force a full authenticated re-download (do not trust a
                # next_index==n_chunks record tied to a failed destination digest).
                path = self._unique_path(parent, os.path.basename(path))
                rec["destination"] = path
                rec["next_index"] = 0
                rec["written"] = 0
                rec["prefix_sha256"] = SHA256.new().hexdigest()
                rec["status"] = "downloading"
                try:
                    self._xftp_dl_persist()
                except Exception:
                    pass
            elif not resume or rec.get("destination") != path:
                path = self._unique_path(parent, os.path.basename(path))
                rec["destination"] = path
        if int(parsed.get("expires") or 0) < int(time.time()):
            rec["status"] = "expired"
            try:
                self._xftp_dl_persist()
            except Exception:
                pass
            return {"ok": False, "error": "File offer has expired", "code": "expired"}

        key = bytes.fromhex(parsed["key"])
        partial = rec["partial_path"]
        next_index = int(rec.get("next_index") or 0)
        written = int(rec.get("written") or 0)
        wire_max = int(parsed["chunk_size"]) + protocol.XFTP_TAG_LEN
        # Bound response body slightly above wire size (reject oversized relay).
        max_resp = wire_max + 64
        lock = self._xftp_dl_lock_for(download_id)
        if not lock.acquire(blocking=False):
            return {
                "ok": False,
                "error": "Download already in progress",
                "code": "busy",
                "download_id": download_id,
            }
        try:
            if resume and next_index > 0:
                written, hasher = self._xftp_dl_verify_partial(
                    partial, written, rec.get("prefix_sha256")
                )
                fd = self._xftp_dl_open_partial(partial, resume=True)
                os.lseek(fd, 0, os.SEEK_END)
            else:
                # Fresh or restart-from-zero: exclusive create (replace corrupt partial).
                try:
                    os.unlink(partial)
                except OSError:
                    pass
                fd = self._xftp_dl_open_partial(partial, resume=False)
                hasher = SHA256.new()
                written = 0
                next_index = 0
                rec["next_index"] = 0
                rec["written"] = 0
                rec["prefix_sha256"] = hasher.hexdigest()
            with os.fdopen(fd, "r+b", closefd=True) as out:
                for index in range(next_index, parsed["n_chunks"]):
                    last_err = None
                    blob = None
                    for attempt in range(5):
                        try:
                            with requests.get(
                                self._xftp_url(parsed["file_id"], index),
                                headers={"X-Sealed-Get": parsed["get_secret"]},
                                timeout=180,
                                stream=True,
                            ) as resp:
                                if resp.status_code == 429:
                                    retry_after = resp.headers.get("Retry-After")
                                    try:
                                        delay = (
                                            float(retry_after)
                                            if retry_after
                                            else 2 ** attempt
                                        )
                                    except ValueError:
                                        delay = 2 ** attempt
                                    time.sleep(min(max(delay, 0.5), 30))
                                    continue
                                if resp.status_code != 200:
                                    raise RuntimeError(_http_error(resp))
                                buf = bytearray()
                                for chunk in resp.iter_content(chunk_size=65536):
                                    if not chunk:
                                        continue
                                    if len(buf) + len(chunk) > max_resp:
                                        raise RuntimeError(
                                            "Relay returned oversized chunk response"
                                        )
                                    buf.extend(chunk)
                                if len(buf) != wire_max:
                                    raise RuntimeError(
                                        "Unexpected chunk wire length from relay"
                                    )
                                blob = bytes(buf)
                                break
                        except requests.RequestException as e:
                            last_err = e
                            time.sleep(min(2 ** attempt, 8))
                            continue
                    if blob is None:
                        raise RuntimeError(f"Download failed ({last_err})")
                    expect_len = parsed["chunk_size"]
                    plain = protocol.xftp_open_chunk(
                        blob,
                        key,
                        index,
                        file_id=parsed["file_id"],
                        plain_len=expect_len,
                        suite=parsed.get("xftp_suite") or protocol.XFTP_SUITE_V2,
                    )
                    remain = parsed["size"] - written
                    if remain <= 0:
                        raise RuntimeError("File was larger than announced")
                    if len(plain) > remain:
                        plain = plain[:remain]
                    hasher.update(plain)
                    out.write(plain)
                    out.flush()
                    os.fsync(out.fileno())
                    written += len(plain)
                    rec["next_index"] = index + 1
                    rec["written"] = written
                    rec["prefix_sha256"] = hasher.hexdigest()
                    rec["status"] = "downloading"
                    self._xftp_dl_persist()
            if written != parsed["size"] or not hmac.compare_digest(
                hasher.hexdigest(), parsed["sha256"]
            ):
                raise RuntimeError("File failed integrity check")
            path = self._xftp_dl_publish_destination(
                partial, path, parsed["size"], parsed["sha256"]
            )
            rec["destination"] = path
            box.pop(download_id, None)
            try:
                self._xftp_dl_persist()
            except Exception as e:
                box[download_id] = rec
                return {
                    "ok": False,
                    "error": f"Download complete but cleanup persist failed: {e}",
                    "code": "persist_failed",
                    "download_id": download_id,
                    "recoverable": True,
                    "path": path,
                }
        except Exception as e:
            rec["status"] = "recoverable_failure"
            rec["last_error"] = str(e)[:300]
            try:
                self._xftp_dl_persist()
            except Exception:
                pass
            return {
                "ok": False,
                "error": str(e),
                "code": "download_failed",
                "recoverable": True,
                "download_id": download_id,
                "written": rec.get("written"),
                "next_index": rec.get("next_index"),
            }
        finally:
            lock.release()
        self._save_dir = parent
        self._reveal_path(path)
        return {
            "ok": True,
            "path": path,
            "download_id": download_id,
            "written": written,
        }

    def resume_xftp_download(self, download_id):
        """Resume a previously interrupted XFTP download by durable id."""
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        rec = self._xftp_dl_records().get(download_id)
        if not isinstance(rec, dict):
            return {"ok": False, "error": "Unknown download"}
        return self.download_xftp(
            rec.get("file_id"),
            download_id=download_id,
            resume=True,
        )

    def export_file(self, digest):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        if not isinstance(digest, str) or not _BLOB_ID_RE.fullmatch(digest):
            return {"ok": False, "error": "Unknown attachment"}
        data = self._load_blob(digest)
        if data is None:
            return {"ok": False, "error": "Attachment is not on this device"}
        name, mime = self._file_meta(digest)
        return {
            "ok": True,
            "name": protocol.sanitize_filename(name),
            "mime": _guess_mime(name, data, mime),
            "data": base64.b64encode(data).decode(),
        }

    def _file_meta(self, digest):
        name = "attachment"
        mime = "application/octet-stream"
        for chat in self.state.get("chats", {}).values():
            for msg in chat.get("messages", []):
                info = msg.get("file") or {}
                if info.get("sha256") == digest:
                    name = info.get("name") or name
                    mime = info.get("mime") or mime
                    return name, mime
        return name, mime

    def _reveal_path(self, path):
        try:
            if sys.platform == "darwin":
                subprocess.Popen(["open", "-R", path])
            elif sys.platform == "win32":
                subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
            else:
                subprocess.Popen(["xdg-open", os.path.dirname(path) or "."])
        except Exception:
            pass

    def _unique_path(self, folder, name):
        base, ext = os.path.splitext(name)
        path = os.path.join(folder, name)
        n = 1
        while os.path.lexists(path):
            path = os.path.join(folder, f"{base} ({n}){ext}")
            n += 1
        return path

    def _pick_save_path(self, name):
        downloads = os.path.join(os.path.expanduser("~"), "Downloads")
        os.makedirs(downloads, exist_ok=True)
        start_dir = getattr(self, "_save_dir", None) or downloads
        try:
            import webview
            window = getattr(self, "_window", None)
            if window is None:
                windows = getattr(webview, "windows", None) or []
                window = windows[0] if windows else None
            if window is None:
                return self._unique_path(downloads, name), False
            save_kind = getattr(webview, "SAVE_DIALOG", None)
            if save_kind is None:
                save_kind = webview.FileDialog.SAVE
            chosen = window.create_file_dialog(
                save_kind,
                directory=start_dir,
                save_filename=name,
            )
            if not chosen:
                return None, True
            path = chosen[0] if isinstance(chosen, (list, tuple)) else chosen
            return str(path), False
        except Exception:
            return self._unique_path(downloads, name), False

    def save_file(self, digest):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        if not isinstance(digest, str) or not _BLOB_ID_RE.fullmatch(digest):
            return {"ok": False, "error": "Unknown attachment"}
        data = self._load_blob(digest)
        if data is None:
            return {"ok": False, "error": "Attachment is not on this device"}
        name = protocol.sanitize_filename(self._file_meta(digest)[0])
        path, cancelled = self._pick_save_path(name)
        if cancelled or not path:
            return {"ok": False, "cancelled": True, "error": "Save cancelled"}
        path = os.path.abspath(os.path.expanduser(str(path)))
        parent = os.path.dirname(path)
        if not parent or not os.path.isdir(parent):
            return {"ok": False, "error": "That folder does not exist"}
        try:
            with open(path, "wb") as f:
                f.write(data)
        except OSError as exc:
            return {"ok": False, "error": f"Could not write file: {exc}"}
        self._save_dir = parent
        self._reveal_path(path)
        return {"ok": True, "path": path}

    def copy_file(self, digest):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        if not isinstance(digest, str) or not _BLOB_ID_RE.fullmatch(digest):
            return {"ok": False, "error": "Unknown attachment"}
        data = self._load_blob(digest)
        if data is None:
            return {"ok": False, "error": "Attachment is not on this device"}
        name, mime = self._file_meta(digest)
        mime = _guess_mime(name, data, mime)
        if sys.platform == "darwin" and mime.startswith("image/"):
            import tempfile
            suffix = ".png" if "png" in mime else ".jpg" if "jpeg" in mime else ".gif" if "gif" in mime else ".bin"
            handle, tmp = tempfile.mkstemp(suffix=suffix)
            try:
                with os.fdopen(handle, "wb") as f:
                    f.write(data)
                quoted = tmp.replace("\\", "\\\\").replace('"', '\\"')
                kind = "«class PNGf»" if suffix == ".png" else "JPEG picture" if suffix == ".jpg" else "«class GIFf»"
                script = f'set the clipboard to (read (POSIX file "{quoted}") as {kind})'
                done = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
                if done.returncode != 0:
                    return {"ok": False, "error": "Could not copy image"}
                return {"ok": True, "kind": "image"}
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        return {"ok": False, "error": "Use Save as… then copy the file from that folder"}

    def _active_call_chat(self):
        chat_id = self.active_chat
        if not chat_id or chat_id not in self.state.get("chats", {}):
            return None, "Pick a conversation first"
        chat = self.state["chats"][chat_id]
        others = [m for m in chat.get("members", []) if m != self.username]
        if not others:
            return None, "No one to call"
        if chat["type"] == "dm":
            return {"mode": "dm", "chat": chat, "peer": others[0]}, None
        if chat["type"] == "group":
            return {"mode": "group", "chat": chat, "members": list(chat["members"])}, None
        return None, "Open a chat first"

    def _call_snapshot(self):
        c = self.call
        if not c:
            return None
        out = {
            "id": c.get("id"),
            "mode": c.get("mode", "dm"),
            "status": c.get("status"),
            "role": c.get("role"),
            "peer": c.get("peer"),
            "group_id": c.get("group_id"),
            "title": c.get("title"),
            "initiator": c.get("initiator"),
            "participants": list(c.get("participants") or []),
        }
        if c.get("status") == "ringing" and c.get("mode") == "dm":
            out["sdp"] = c.get("sdp")
        return out

    def _group_chat(self, group_id):
        if not protocol.valid_group_id(group_id):
            return None
        return self.state.get("chats", {}).get(f"grp:{group_id}")

    def _call_busy(self):
        return bool(self.call and self.call.get("status") in ("calling", "ringing", "live"))

    def _pack_call(self, event, sdp=None, candidate=None, call_id=None, group_id=None):
        cid = call_id or (self.call or {}).get("id")
        gid = group_id if group_id is not None else (self.call or {}).get("group_id")
        return protocol.pack_call(event, cid, sdp=sdp, candidate=candidate, group_id=gid)

    def _fanout_call(self, usernames, packed):
        sent = 0
        for u in usernames or []:
            if u == self.username:
                continue
            result = self._send_envelope(u, packed, self._suite_label())
            if result.get("ok"):
                sent += 1
        return sent

    def _notify_call(self, user, event, sdp=None, candidate=None, call_id=None, group_id=None):
        try:
            packed = self._pack_call(event, sdp=sdp, candidate=candidate, call_id=call_id, group_id=group_id)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        return self._send_envelope(user, packed, self._suite_label())

    def _clear_call(self):
        self.call = None

    def _emit_call(self, event, **extra):
        payload = {"type": "call", "event": event}
        if "from_user" in extra:
            extra["from"] = extra.pop("from_user")
        if self.call:
            payload["call_id"] = self.call.get("id")
            payload["mode"] = self.call.get("mode", "dm")
            payload["peer"] = self.call.get("peer")
            payload["group_id"] = self.call.get("group_id")
            payload["title"] = self.call.get("title")
            payload["initiator"] = self.call.get("initiator")
            payload["participants"] = list(self.call.get("participants") or [])
            payload["status"] = self.call.get("status")
            payload["role"] = self.call.get("role")
        payload.update(extra)
        self._emit(payload)

    def call_start(self, sdp=None):
        if sdp == "":
            sdp = None
        target, err = self._active_call_chat()
        if err:
            return {"ok": False, "error": err}
        if self._call_busy():
            return {"ok": False, "error": "Already in a call"}
        if target["mode"] == "dm":
            if not sdp:
                return {"ok": False, "error": "Missing call offer"}
            call_id = protocol.new_call_id()
            peer = target["peer"]
            try:
                packed = protocol.pack_call("offer", call_id, sdp=sdp)
            except ValueError as e:
                return {"ok": False, "error": str(e)}
            result = self._send_envelope(peer, packed, self._suite_label())
            if not result.get("ok"):
                return result
            self.call = {
                "id": call_id,
                "mode": "dm",
                "peer": peer,
                "role": "caller",
                "status": "calling",
                "sdp": sdp,
                "participants": [self.username, peer],
                "initiator": self.username,
            }
            self._emit_call("local-start", from_user=self.username)
            return {"ok": True, "call_id": call_id, "peer": peer, "mode": "dm"}

        chat = target["chat"]
        call_id = protocol.new_call_id()
        try:
            packed = protocol.pack_call("ring", call_id, group_id=chat["group_id"])
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        members = [m for m in chat["members"] if m != self.username]
        sent = self._fanout_call(members, packed)
        if sent == 0 and members:
            return {"ok": False, "error": "Could not reach anyone in the group"}
        self.call = {
            "id": call_id,
            "mode": "group",
            "group_id": chat["group_id"],
            "title": chat.get("title") or "Group",
            "role": "caller",
            "status": "calling",
            "initiator": self.username,
            "participants": [self.username],
        }
        self._emit_call("local-start")
        return {
            "ok": True,
            "call_id": call_id,
            "mode": "group",
            "participants": [self.username],
            "title": self.call["title"],
        }

    def call_join(self):
        if not self.call or self.call.get("mode") != "group" or self.call.get("status") != "ringing":
            return {"ok": False, "error": "No incoming group call"}
        chat = self._group_chat(self.call.get("group_id"))
        if not chat or self.username not in chat.get("members", []):
            return {"ok": False, "error": "You are not in this group"}
        claimed = list(self.call.get("participants") or [])
        if self.username not in claimed and len(claimed) >= protocol.MAX_CALL_PARTICIPANTS:
            return {"ok": False, "error": f"Call is full ({protocol.MAX_CALL_PARTICIPANTS} people)"}
        admitted = protocol.admit_call_participants(
            self.call.get("initiator"), claimed + [self.username]
        )
        if self.username not in admitted:
            return {"ok": False, "error": f"Call is full ({protocol.MAX_CALL_PARTICIPANTS} people)"}
        hints = [p for p in admitted if p != self.username]
        self.call["participants"] = [self.username]
        self.call["role"] = "callee"
        self.call["status"] = "live"
        try:
            packed = self._pack_call("join")
        except ValueError as e:
            self._clear_call()
            return {"ok": False, "error": str(e)}
        self._fanout_call(chat["members"], packed)
        self._emit_call("local-join")
        return {
            "ok": True,
            "call_id": self.call["id"],
            "mode": "group",
            "participants": [self.username],
            "peers": hints,
        }

    def call_signal(self, event, call_id, sdp=None, candidate=None, peer=None):
        if sdp == "":
            sdp = None
        if peer == "":
            peer = None
        if event not in ("answer", "ice", "hangup", "reject", "offer"):
            return {"ok": False, "error": "Invalid call event"}
        if not self.call or self.call.get("id") != call_id:
            return {"ok": False, "error": "No matching call"}
        if self.call.get("mode") == "dm":
            dest = self.call.get("peer")
            if not dest:
                return {"ok": False, "error": "No matching call"}
            if event == "offer":
                return {"ok": False, "error": "Invalid call event"}
            try:
                packed = protocol.pack_call(event, call_id, sdp=sdp, candidate=candidate)
            except ValueError as e:
                return {"ok": False, "error": str(e)}
            result = self._send_envelope(dest, packed, self._suite_label())
            if not result.get("ok"):
                return result
            if event in ("hangup", "reject"):
                self._clear_call()
                self._emit_call_gone(event, call_id)
            elif event == "answer":
                self.call["status"] = "live"
            return {"ok": True}

        chat = self._group_chat(self.call.get("group_id"))
        if not chat:
            return {"ok": False, "error": "No matching call"}
        if event == "reject":
            dest = self.call.get("initiator") or peer
            if dest and dest != self.username:
                self._notify_call(dest, "reject")
            gone_id = call_id
            self._clear_call()
            self._emit_call_gone("reject", gone_id)
            return {"ok": True}
        if event == "hangup":
            if peer:
                try:
                    peer = protocol.normalize_username(peer)
                except ValueError:
                    return {"ok": False, "error": "Invalid peer"}
                self._notify_call(peer, "hangup")
                parts = [p for p in (self.call.get("participants") or []) if p != peer]
                self.call["participants"] = parts
                self._emit_call("peer-left", from_user=peer, peer=peer)
                return {"ok": True}
            members = list(chat.get("members") or [])
            try:
                packed = self._pack_call("hangup")
            except ValueError:
                packed = None
            if packed:
                self._fanout_call(members, packed)
            gone_id = call_id
            self._clear_call()
            self._emit_call_gone("hangup", gone_id)
            return {"ok": True}
        if event in ("offer", "answer", "ice"):
            if not peer:
                return {"ok": False, "error": "Missing call peer"}
            try:
                peer = protocol.normalize_username(peer)
            except ValueError:
                return {"ok": False, "error": "Invalid peer"}
            if peer == self.username or peer not in chat.get("members", []):
                return {"ok": False, "error": "Invalid call peer"}
            result = self._notify_call(peer, event, sdp=sdp, candidate=candidate)
            if not result.get("ok"):
                return result
            if event == "answer":
                self.call["status"] = "live"
            return {"ok": True}
        return {"ok": False, "error": "Invalid call event"}

    def _emit_call_gone(self, event, call_id):
        self._emit({"type": "call", "event": event, "call_id": call_id})

    def call_hangup(self):
        if not self.call:
            return {"ok": True}
        call_id = self.call["id"]
        if self.call.get("mode") == "group":
            return self.call_signal("hangup", call_id, None, None, None)
        peer = self.call.get("peer")
        try:
            packed = protocol.pack_call("hangup", call_id)
            if peer:
                self._send_envelope(peer, packed, self._suite_label())
        except Exception:
            pass
        self._clear_call()
        self._emit_call_gone("hangup", call_id)
        return {"ok": True}

    def create_group(self, title, usernames):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        raw = [u.strip() for u in (usernames or "").replace(",", " ").split() if u.strip()]
        try:
            members = [self.username] + [protocol.normalize_username(u) for u in raw]
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        members = list(dict.fromkeys(members))
        if self.username not in members:
            members.insert(0, self.username)
        if len(members) < 2:
            return {"ok": False, "error": "Add at least one other username"}
        pubs_ok = []
        for u in members:
            if u == self.username:
                continue
            looked = self.lookup(u)
            if not looked.get("ok"):
                return {"ok": False, "error": f"@{u}: {looked.get('error')}"}
            pubs_ok.append(u)
        group_id = protocol.new_group_id()
        epoch = 1
        try:
            packed = protocol.pack_group(
                group_id, title, members, "", event="invite", membership_epoch=epoch
            )
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        cid = f"grp:{group_id}"
        with self.lock:
            self.state["chats"][cid] = {
                "type": "group",
                "group_id": group_id,
                "title": (title or "Group").strip()[:40] or "Group",
                "members": members,
                "membership_epoch": epoch,
                "creator": self.username,
                "messages": [],
                "updated": time.time(),
            }
            self.active_chat = cid
        create_id = get_random_bytes(8).hex()
        for u in pubs_ok:
            result = self._send_envelope(
                u,
                packed,
                self._suite_label(),
                op_key=f"gcreate:{group_id}:{create_id}:{u}",
            )
            if not result.get("ok"):
                return {"ok": False, "error": f"Invite to @{u} failed: {result.get('error')}"}
        self._append_local(cid, self.username, "Created an encrypted group. The relay cannot see the member list.", self._suite_label())
        self._persist()
        self._emit({"type": "ready"})
        return {"ok": True, "id": cid}

    def invite_to_group(self, usernames):
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        chat_id = self.active_chat
        if not chat_id or chat_id not in self.state.get("chats", {}):
            return {"ok": False, "error": "Open a group first"}
        chat = self.state["chats"][chat_id]
        if chat["type"] != "group":
            return {"ok": False, "error": "Invites are for groups only"}
        if chat.get("left"):
            return {"ok": False, "error": "You are no longer a member of this group"}
        if chat.get("creator") != self.username:
            return {"ok": False, "error": "Only the group creator can invite"}
        raw = [u.strip() for u in (usernames or "").replace(",", " ").split() if u.strip()]
        try:
            newcomers = [protocol.normalize_username(u) for u in raw]
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        newcomers = [u for u in dict.fromkeys(newcomers) if u not in chat["members"]]
        if not newcomers:
            return {"ok": False, "error": "Add at least one new username"}
        members = list(chat["members"]) + newcomers
        if len(members) > protocol.MAX_GROUP_MEMBERS:
            return {"ok": False, "error": f"Groups can have at most {protocol.MAX_GROUP_MEMBERS} members"}
        for u in newcomers:
            looked = self.lookup(u)
            if not looked.get("ok"):
                return {"ok": False, "error": f"@{u}: {looked.get('error')}"}
        epoch = int(chat.get("membership_epoch") or 1) + 1
        try:
            packed_invite = protocol.pack_group(
                chat["group_id"], chat["title"], members, "", event="invite", membership_epoch=epoch
            )
            packed_update = protocol.pack_group(
                chat["group_id"], chat["title"], members, "", event="update", membership_epoch=epoch
            )
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        existing = [m for m in chat["members"] if m != self.username]
        # Persist intended membership before fan-out so crash/retry cannot diverge locally.
        op = {
            "op_id": get_random_bytes(8).hex(),
            "chat_id": chat_id,
            "kind": "invite",
            "prev_epoch": int(chat.get("membership_epoch") or 1),
            "epoch": epoch,
            "members": list(members),
            "pending": (
                [{"user": u, "event": "invite"} for u in newcomers]
                + [{"user": u, "event": "update"} for u in existing]
            ),
            "done": [],
        }
        chat["members"] = members
        chat["membership_epoch"] = epoch
        self.state.setdefault("pending_membership", {})[op["op_id"]] = op
        self._persist()
        fail = self._fanout_membership_op(op, packed_invite, packed_update)
        if fail:
            self._persist()
            return {
                "ok": False,
                "error": fail,
                "code": "partial",
                "membership_epoch": epoch,
                "op_id": op["op_id"],
            }
        self.state.get("pending_membership", {}).pop(op["op_id"], None)
        names = ", ".join("@" + u for u in newcomers)
        self._append_local(chat_id, self.username, "Invited " + names + ".", self._suite_label())
        self._persist()
        self._emit({"type": "ready"})
        return {"ok": True, "id": chat_id, "members": members, "membership_epoch": epoch}

    def remove_from_group(self, usernames):
        """Creator-only membership removal; advances membership_epoch (COR-10)."""
        if not self.username:
            return {"ok": False, "error": "Not signed in"}
        chat_id = self.active_chat
        if not chat_id or chat_id not in self.state.get("chats", {}):
            return {"ok": False, "error": "Open a group first"}
        chat = self.state["chats"][chat_id]
        if chat["type"] != "group":
            return {"ok": False, "error": "Removals are for groups only"}
        if chat.get("creator") != self.username:
            return {"ok": False, "error": "Only the group creator can remove members"}
        raw = [u.strip() for u in (usernames or "").replace(",", " ").split() if u.strip()]
        try:
            victims = [protocol.normalize_username(u) for u in raw]
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        victims = [
            u
            for u in dict.fromkeys(victims)
            if u in chat["members"] and u != self.username
        ]
        if not victims:
            return {"ok": False, "error": "Name members to remove (not yourself)"}
        members = [m for m in chat["members"] if m not in victims]
        if len(members) < 1:
            return {"ok": False, "error": "Refusing to empty the group"}
        epoch = int(chat.get("membership_epoch") or 1) + 1
        try:
            packed_update = protocol.pack_group(
                chat["group_id"],
                chat["title"],
                members,
                "",
                event="update",
                membership_epoch=epoch,
            )
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        notify = [m for m in chat["members"] if m != self.username]
        op = {
            "op_id": get_random_bytes(8).hex(),
            "chat_id": chat_id,
            "kind": "remove",
            "prev_epoch": int(chat.get("membership_epoch") or 1),
            "epoch": epoch,
            "members": list(members),
            "pending": [{"user": u, "event": "update"} for u in notify],
            "done": [],
        }
        chat["members"] = members
        chat["membership_epoch"] = epoch
        self.state.setdefault("pending_membership", {})[op["op_id"]] = op
        self._persist()
        fail = self._fanout_membership_op(op, None, packed_update)
        if fail:
            self._persist()
            return {
                "ok": False,
                "error": fail,
                "code": "partial",
                "membership_epoch": epoch,
                "op_id": op["op_id"],
            }
        self.state.get("pending_membership", {}).pop(op["op_id"], None)
        names = ", ".join("@" + u for u in victims)
        self._append_local(chat_id, self.username, "Removed " + names + ".", self._suite_label())
        self._persist()
        self._emit({"type": "ready"})
        return {"ok": True, "id": chat_id, "members": members, "membership_epoch": epoch}

    def _fanout_membership_op(self, op, packed_invite, packed_update):
        """Send remaining membership notices; returns error string on first failure.

        Progress advances only after durable relay acceptance. Sealed ciphertext for
        each pending recipient is retained across retries / process restart.
        """
        remaining = list(op.get("pending") or [])
        while remaining:
            item = remaining[0]
            u = item["user"]
            packed = packed_invite if item.get("event") == "invite" else packed_update
            if packed is None:
                return f"Missing packed membership payload for @{u}"
            op_key = f"memb:{op['op_id']}:{u}:{item.get('event')}"
            sealed = item.get("sealed")
            result = self._send_envelope(
                u,
                packed,
                self._suite_label(),
                op_key=op_key,
                sealed=sealed,
            )
            if not result.get("ok"):
                if result.get("payload"):
                    item["sealed"] = result["payload"]
                op["pending"] = remaining
                self._persist()
                return f"Could not notify @{u}: {result.get('error')}"
            item.pop("sealed", None)
            op.setdefault("done", []).append(item)
            remaining = remaining[1:]
            op["pending"] = remaining
            self._persist()
        op["pending"] = []
        return None

    def _revalidate_group_op(self, op, chat):
        """Check membership/epoch before submitting new group content.

        Returns (ok, error_or_none, filtered_pending).
        Already-accepted recipients in ``done`` are preserved historically;
        only *new* submissions are gated by current membership.
        """
        if not chat:
            return False, "group chat missing", []
        if chat.get("left"):
            return False, "you are no longer a member of this group", []
        current_epoch = int(chat.get("membership_epoch") or 1)
        op_epoch = int(op.get("epoch") or 1)
        if current_epoch != op_epoch:
            return (
                False,
                (
                    f"membership epoch changed ({op_epoch} → {current_epoch}); "
                    "refusing to submit stale group content under a new epoch"
                ),
                [],
            )
        members = set(chat.get("members") or [])
        if self.username not in members:
            return False, "sender not in current membership", []
        pending = list(op.get("pending") or [])
        eligible = [m for m in pending if m in members]
        removed = [m for m in pending if m not in members]
        if removed:
            # Drop removed targets from the retry set; do not send to them.
            op["skipped_removed"] = list(
                dict.fromkeys(list(op.get("skipped_removed") or []) + removed)
            )
            op["pending"] = eligible
        return True, None, eligible

    def retry_pending_group_ops(self, op_id=None):
        """Retry remaining recipients for a partial group content fan-out."""
        ops_map = self.state.get("pending_group_ops") or {}
        if op_id:
            ops = [ops_map[op_id]] if op_id in ops_map else []
        else:
            ops = list(ops_map.values())
        if not ops:
            return {"ok": True, "retried": 0}
        retried = 0
        errors = []
        for op in ops:
            chat_id = op.get("chat_id")
            chat = (self.state.get("chats") or {}).get(chat_id)
            send_id = op.get("op_id")
            ok_mem, mem_err, pending = self._revalidate_group_op(op, chat)
            if not ok_mem:
                errors.append(f"{send_id}: {mem_err}")
                op["status"] = "stale_membership"
                self._persist()
                continue
            packed = op.get("packed")
            if not isinstance(packed, str) or not packed:
                errors.append(f"{send_id}: missing packed payload")
                continue
            kind = op.get("kind") or "message"
            prefix = {"message": "gmsg", "file": "file", "xftp": "xftp"}.get(kind, "gmsg")
            done = list(op.get("done") or [])
            if not pending:
                # All remaining targets removed — finalize locally if any accepts.
                self.state.get("pending_group_ops", {}).pop(send_id, None)
                self._finalize_group_op_local(op, chat_id, kind)
                self._persist()
                self._emit({"type": "ready"})
                continue
            while pending:
                member = pending[0]
                op_key = f"{prefix}:{chat_id}:{send_id}:{member}"
                meta = {
                    "chat_id": chat_id,
                    "kind": kind,
                    "group_op_id": send_id,
                    "preview": op.get("preview"),
                    "sha256": op.get("sha256"),
                    "file_name": op.get("file_name"),
                    "mime": op.get("mime"),
                    "size": op.get("size"),
                }
                result = self._send_envelope(
                    member,
                    packed,
                    self._suite_label(),
                    op_key=op_key,
                    outbox_meta=meta,
                )
                retried += 1
                if not result.get("ok"):
                    op["pending"] = list(pending)
                    op["done"] = list(done)
                    op["status"] = "partial"
                    self._persist()
                    errors.append(f"@{member}: {result.get('error')}")
                    break
                with self.lock:
                    self._finalize_outbox_entry(op_key)
                done.append(member)
                pending = pending[1:]
                op["pending"] = list(pending)
                op["done"] = list(done)
                self._persist()
            else:
                self.state.get("pending_group_ops", {}).pop(send_id, None)
                self._finalize_group_op_local(op, chat_id, kind)
                self._persist()
                self._emit({"type": "ready"})
                continue
            op["pending"] = list(pending)
            op["done"] = list(done)
        out = {"ok": not errors, "retried": retried}
        if errors:
            out["error"] = "; ".join(errors[:5])
            out["code"] = "partial"
        return out

    def _finalize_group_op_local(self, op, chat_id, kind):
        """Append the local conversation item once for a completed group op."""
        if op.get("local_finalized"):
            return
        preview = op.get("preview")
        if kind == "message" and preview:
            self._append_local(chat_id, self.username, preview, self._suite_label())
        elif kind == "file":
            preview = preview or f"📎 {op.get('file_name') or 'attachment'}"
            extra = None
            if op.get("sha256"):
                extra = {
                    "file": {
                        "name": op.get("file_name") or "attachment",
                        "mime": op.get("mime") or "application/octet-stream",
                        "size": int(op.get("size") or 0),
                        "sha256": op["sha256"],
                    }
                }
            self._append_local(
                chat_id, self.username, preview, self._suite_label(), extra
            )
        elif kind == "xftp":
            preview = preview or "📦 large file"
            extra = {"xftp": op.get("xftp")} if op.get("xftp") else None
            self._append_local(
                chat_id, self.username, preview, self._suite_label(), extra
            )
        op["local_finalized"] = True

    def retry_pending_membership(self, op_id=None):
        """Retry durable membership fan-out after partial failure (COR-10)."""
        pending_map = self.state.get("pending_membership") or {}
        if op_id:
            ops = [pending_map[op_id]] if op_id in pending_map else []
        else:
            ops = list(pending_map.values())
        if not ops:
            return {"ok": True, "retried": 0}
        retried = 0
        errors = []
        for op in ops:
            chat = self.state.get("chats", {}).get(op["chat_id"])
            if not chat:
                continue
            try:
                packed_invite = protocol.pack_group(
                    chat["group_id"],
                    chat["title"],
                    op["members"],
                    "",
                    event="invite",
                    membership_epoch=op["epoch"],
                )
                packed_update = protocol.pack_group(
                    chat["group_id"],
                    chat["title"],
                    op["members"],
                    "",
                    event="update",
                    membership_epoch=op["epoch"],
                )
            except ValueError as e:
                errors.append(str(e))
                continue
            # Only unfinished recipients remain in pending.
            fail = self._fanout_membership_op(op, packed_invite, packed_update)
            retried += 1
            if fail:
                errors.append(fail)
                self._persist()
            else:
                pending_map.pop(op["op_id"], None)
                self._persist()
        return {
            "ok": not errors,
            "retried": retried,
            "error": "; ".join(errors) if errors else None,
        }

    def _append_local(self, chat_id, sender, text, scheme, extra=None):
        chat = self.state["chats"][chat_id]
        msg = {
            "from": sender,
            "text": text,
            "ts": int(time.time()),
            "scheme": scheme,
            "mine": sender == self.username,
        }
        if extra:
            msg.update(extra)
        chat["messages"].append(msg)
        if len(chat["messages"]) > MAX_CHAT_MESSAGES:
            chat["messages"] = chat["messages"][-MAX_CHAT_MESSAGES:]
        chat["updated"] = time.time()

    def _handle_file(self, chat_id, sender, scheme, file_info):
        self._store_blob(file_info["sha256"], file_info["data"])
        extra = {"file": {k: file_info[k] for k in ("name", "mime", "size", "sha256")}}
        preview = f"📎 {file_info['name']} ({_size_label(file_info['size'])})"
        self._append_local(chat_id, sender, preview, scheme, extra)

    def _ingest_call(self, sender, payload, inner, fingerprint=None):
        event = inner["event"]
        call_id = inner["call_id"]
        group_id = inner.get("group_id")
        age = abs(int(time.time()) - int(payload.get("timestamp", 0)))
        if group_id:
            self._ingest_group_call(sender, inner, age)
            return
        if self.call and self.call.get("mode") == "group" and self._call_busy() and self.call.get("id") != call_id:
            if event == "offer":
                try:
                    packed = protocol.pack_call("reject", call_id)
                    self._send_envelope(sender, packed, self._suite_label())
                except Exception:
                    pass
            return
        if event == "offer":
            self._ensure_dm(sender, fingerprint)
            if age > CALL_OFFER_SECONDS:
                return
            if self._call_busy():
                if self.call.get("id") != call_id:
                    try:
                        packed = protocol.pack_call("reject", call_id)
                        self._send_envelope(sender, packed, self._suite_label())
                    except Exception:
                        pass
                return
            self.call = {
                "id": call_id,
                "mode": "dm",
                "peer": sender,
                "role": "callee",
                "status": "ringing",
                "sdp": inner.get("sdp"),
                "participants": [sender, self.username],
                "initiator": sender,
            }
            self._emit_call("offer", from_user=sender, sdp=inner.get("sdp"))
            return
        if not self.call or self.call.get("id") != call_id or self.call.get("peer") != sender:
            return
        if event == "answer":
            if self.call.get("role") != "caller":
                return
            self.call["status"] = "live"
        elif event in ("hangup", "reject"):
            gone = call_id
            self._clear_call()
            self._emit({"type": "call", "event": event, "from": sender, "call_id": gone, "mode": "dm"})
            return
        elif event != "ice":
            return
        self._emit({
            "type": "call",
            "event": event,
            "from": sender,
            "call_id": call_id,
            "mode": "dm",
            "sdp": inner.get("sdp"),
            "candidate": inner.get("candidate"),
        })

    def _install_group_ring(self, sender, inner, auto_join=False):
        chat = self._group_chat(inner.get("group_id"))
        self.call = {
            "id": inner["call_id"],
            "mode": "group",
            "group_id": inner["group_id"],
            "title": (chat or {}).get("title") or "Group",
            "role": "callee",
            "status": "ringing",
            "initiator": sender,
            "participants": [sender],
        }
        self._emit_call("ring", from_user=sender, auto_join=auto_join)

    def _abandon_group_call(self, reason="hangup"):
        if not self.call or self.call.get("mode") != "group":
            self._clear_call()
            return
        chat = self._group_chat(self.call.get("group_id"))
        call_id = self.call.get("id")
        members = list((chat or {}).get("members") or [])
        try:
            packed = self._pack_call("hangup")
        except Exception:
            packed = None
        self._clear_call()
        if packed:
            self._fanout_call(members, packed)
        self._emit({"type": "call", "event": reason, "call_id": call_id, "mode": "group"})

    def _ingest_group_call(self, sender, inner, age):
        event = inner["event"]
        call_id = inner["call_id"]
        group_id = inner["group_id"]
        chat = self._group_chat(group_id)
        if not chat or sender not in chat.get("members", []) or self.username not in chat.get("members", []):
            return
        if event == "ring":
            if age > CALL_OFFER_SECONDS:
                return
            if not self._call_busy():
                self._install_group_ring(sender, inner)
                return
            if self.call.get("id") == call_id:
                return
            same = self.call.get("mode") == "group" and self.call.get("group_id") == group_id
            if same and call_id < self.call.get("id") and self.call.get("status") != "live":
                was_calling = self.call.get("status") == "calling" and self.call.get("initiator") == self.username
                self._abandon_group_call("glare")
                self._install_group_ring(sender, inner, auto_join=was_calling)
                return
            try:
                packed = protocol.pack_call("reject", call_id, group_id=group_id)
                self._send_envelope(sender, packed, self._suite_label())
            except Exception:
                pass
            return
        if not self.call or self.call.get("id") != call_id or self.call.get("group_id") != group_id:
            return
        if event == "join":
            if sender == self.username:
                return
            already = sender in (self.call.get("participants") or [])
            if already:
                return
            if self.call.get("status") == "ringing":
                parts = list(self.call.get("participants") or []) + [sender]
                self.call["participants"] = protocol.admit_call_participants(self.call.get("initiator"), parts)
                self._emit_call("join", from_user=sender)
                return
            if self.call.get("status") not in ("calling", "live"):
                return
            parts = list(self.call.get("participants") or []) + [sender]
            admitted = protocol.admit_call_participants(self.call.get("initiator"), parts)
            if sender not in admitted:
                notifier = sorted(admitted)[0] if admitted else None
                if notifier == self.username:
                    try:
                        packed = protocol.pack_call("busy", call_id, group_id=group_id)
                        self._send_envelope(sender, packed, self._suite_label())
                    except Exception:
                        pass
                return
            self.call["participants"] = admitted
            if self.call.get("status") == "calling":
                self.call["status"] = "live"
            try:
                packed = self._pack_call("join")
            except ValueError:
                packed = None
            if packed:
                self._send_envelope(sender, packed, self._suite_label())
            self._emit_call("join", from_user=sender)
            return
        if event == "busy":
            others = [p for p in (self.call.get("participants") or []) if p != self.username]
            if others:
                return
            gone = call_id
            self._clear_call()
            self._emit({"type": "call", "event": "busy", "from": sender, "call_id": gone, "mode": "group"})
            return
        if event == "reject":
            return
        if event == "hangup":
            parts = [p for p in (self.call.get("participants") or []) if p != sender]
            self.call["participants"] = parts
            if self.call.get("status") == "ringing" and not parts:
                gone = call_id
                self._clear_call()
                self._emit({
                    "type": "call",
                    "event": "hangup",
                    "from": sender,
                    "call_id": gone,
                    "mode": "group",
                    "participants": [],
                })
                return
            if self.call.get("status") == "live" and parts == [self.username]:
                self.call["status"] = "calling"
            self._emit_call("hangup", from_user=sender)
            return
        if event in ("offer", "answer", "ice"):
            if self.call.get("status") not in ("calling", "live"):
                return
            if sender not in (self.call.get("participants") or []):
                parts = list(self.call.get("participants") or []) + [sender]
                admitted = protocol.admit_call_participants(self.call.get("initiator"), parts)
                if sender not in admitted:
                    return
                self.call["participants"] = admitted
            self._emit_call(
                event,
                from_user=sender,
                sdp=inner.get("sdp"),
                candidate=inner.get("candidate"),
            )

    def _payload_content_key(self, payload):
        """Unauthenticated content identity for poison rejection (not msg_nonce)."""
        import hashlib
        import json as _json

        try:
            blob = _json.dumps(payload, sort_keys=True, separators=(",", ":"))
        except Exception:
            blob = repr(payload)
        return hashlib.sha256(blob.encode("utf-8", errors="replace")).hexdigest()

    def _ingest(self, sender, payload, persist=True):
        """Process one envelope. Returns status for ack gating.

        Dedup of successful messages uses authenticated sender+msg_nonce only
        after cryptographic open succeeds. Terminal rejects are keyed by content
        digest so an unauthenticated claimed nonce cannot suppress a later valid
        envelope that happens to reuse that identifier string.

        When persist=True, in-memory chat/membership/seen mutations are applied
        against a snapshot and rolled back if keyfile persistence fails so
        redelivery cannot create duplicate user-visible messages.
        """
        if not payload:
            return "reject"
        with self.lock:
            try:
                sender = protocol.normalize_username(sender or payload.get("sender"))
            except ValueError:
                return "reject"
            content_key = self._payload_content_key(payload)
            if content_key in self.state.get("rejected", []):
                return "reject"
            looked = self.lookup(sender)
            if looked.get("code") in ("tofu", "suite"):
                self._emit({"type": "error", "error": looked.get("error")})
                return "blocked"
            if not looked.get("ok"):
                return "retry"
            import pq_rotate

            plaintext, ok, reason = pq_rotate.open_message_with_historical(
                payload,
                recipient_keys=self.keys,
                sender_pubs=looked["public_keys"],
                expected_recipient=self.username,
                state=self.state,
            )
            if not ok:
                snap = self._clone_state() if persist else None
                self._mark_processed(content_key, bucket="rejected")
                if persist:
                    try:
                        self._persist()
                    except Exception:
                        self._restore_state(snap)
                        return "retry"
                return "reject"
            # Authenticated only after successful open.
            nonce = pq_client.envelope_replay_id(payload)
            dkey = self._dedupe_key(sender, nonce)
            if dkey and dkey in self.state.get("seen", []):
                return "duplicate"
            inner = protocol.parse_inner(plaintext)
            if not inner:
                snap = self._clone_state() if persist else None
                self._mark_processed(content_key, bucket="rejected")
                if persist:
                    try:
                        self._persist()
                    except Exception:
                        self._restore_state(snap)
                        return "retry"
                return "reject"
            snap = self._clone_state() if persist else None
            call_snap = getattr(self, "call", None)
            scheme = payload.get("suite") or payload.get("scheme")
            if inner["kind"] == "call":
                self._ingest_call(sender, payload, inner, looked.get("fingerprint"))
                status = "ok"
            elif inner["kind"] == "file":
                cid = self._ensure_dm(sender, looked["fingerprint"])
                self._handle_file(cid, sender, scheme, inner)
                status = "ok"
            elif inner["kind"] == "xftp":
                cid = self._ensure_dm(sender, looked["fingerprint"])
                self._handle_xftp(cid, sender, scheme, inner)
                status = "ok"
            elif inner["kind"] == "direct":
                cid = self._ensure_dm(sender, looked["fingerprint"])
                self._append_local(cid, sender, inner["text"], scheme)
                status = "ok"
            else:
                status = self._ingest_group(
                    sender, inner, scheme, looked.get("fingerprint")
                )
            if status == "ok":
                self._mark_processed(dkey, bucket="seen")
                if persist:
                    try:
                        self._persist()
                    except Exception:
                        self._restore_state(snap)
                        if hasattr(self, "call"):
                            self.call = call_snap
                        return "retry"
            elif status == "reject" and persist:
                try:
                    self._persist()
                except Exception:
                    self._restore_state(snap)
                    if hasattr(self, "call"):
                        self.call = call_snap
                    return "retry"
            return status

    def _ingest_group(self, sender, inner, scheme, fingerprint=None):
        """Apply group control/content. Returns ingest status (never silent ok)."""
        gid = inner["group_id"]
        cid = f"grp:{gid}"
        chats = self.state.setdefault("chats", {})
        packet_members = inner["members"]
        packet_epoch = int(inner.get("membership_epoch") or 1)
        event = inner.get("event")
        # Removal notice: creator update that omits the local user.
        if (
            cid in chats
            and event == "update"
            and self.username not in packet_members
            and sender == chats[cid].get("creator")
            and sender in (chats[cid].get("members") or [])
        ):
            chat = chats[cid]
            local_epoch = int(chat.get("membership_epoch") or 1)
            if packet_epoch > local_epoch:
                chat["membership_epoch"] = packet_epoch
                chat["members"] = list(packet_members)
                chat["left"] = True
                self._append_local(
                    cid,
                    sender,
                    "You were removed from this group. Future messages will be ignored.",
                    scheme,
                )
                return "ok"
            return "duplicate"
        if self.username not in packet_members or sender not in packet_members:
            return "reject"
        if cid not in chats:
            if event != "invite":
                # Future content before invite — keep queued.
                return "blocked"
            chats[cid] = {
                "type": "group",
                "group_id": gid,
                "title": inner["title"],
                "members": packet_members,
                "membership_epoch": packet_epoch,
                "creator": sender,
                "messages": [],
                "updated": time.time(),
            }
            if inner.get("text"):
                self._append_local(cid, sender, inner["text"], scheme)
            else:
                self._append_local(
                    cid,
                    sender,
                    f"Added you to “{inner['title']}”. Member list stays on your device.",
                    scheme,
                )
            return "ok"
        chat = chats[cid]
        if chat.get("left"):
            # Controlled reinvitation: only a newer-epoch invite from the creator
            # clears left. Equal/older epochs are not idempotent rejoin transitions.
            local_epoch = int(chat.get("membership_epoch") or 1)
            if (
                event == "invite"
                and sender == chat.get("creator")
                and packet_epoch > local_epoch
            ):
                chat["left"] = False
                chat["members"] = list(packet_members)
                chat["membership_epoch"] = packet_epoch
                chat["title"] = inner["title"]
                self._append_local(
                    cid, sender, f"Rejoined “{inner['title']}”.", scheme
                )
                return "ok"
            if event == "invite" and packet_epoch <= local_epoch:
                return "reject"
            return "reject"
        if sender not in chat["members"] and event not in ("invite", "update"):
            return "reject"
        local_epoch = int(chat.get("membership_epoch") or 1)
        creator = chat.get("creator")
        if event in ("invite", "update"):
            if creator and sender == creator and packet_epoch > local_epoch:
                chat["members"] = packet_members
                chat["title"] = inner["title"]
                chat["membership_epoch"] = packet_epoch
                return "ok"
            if packet_epoch <= local_epoch:
                return "duplicate"
            return "blocked"
        # Content events must bind to the current membership epoch.
        if packet_epoch > local_epoch:
            return "blocked"
        if packet_epoch < local_epoch:
            return "reject"
        if self.username not in chat["members"] or sender not in chat["members"]:
            return "reject"
        if event == "file" and inner.get("file"):
            self._handle_file(cid, sender, scheme, inner["file"])
            return "ok"
        if event == "xftp" and inner.get("xftp"):
            self._handle_xftp(cid, sender, scheme, inner["xftp"])
            return "ok"
        if inner.get("text"):
            self._append_local(cid, sender, inner["text"], scheme)
            return "ok"
        return "reject"

    def _handle_xftp(self, chat_id, sender, scheme, offer):
        parsed = protocol._xftp_offer_fields(offer)
        if not parsed:
            return
        extra = {"xftp": parsed}
        preview = f"📦 {parsed['name']} ({_size_label(parsed['size'])}) · large file"
        self._append_local(chat_id, sender, preview, scheme, extra)


class JsBridge:
    def __init__(self, messenger):
        self.m = messenger

    def signup(self, username, passphrase, confirm, invite=""):
        return self.m.signup(username, passphrase, confirm, invite)

    def job_status(self):
        return self.m.job_status()

    def login(self, username, passphrase):
        return self.m.login(username, passphrase)

    def snapshot(self):
        return self.m.snapshot()

    def poll(self):
        return self.m.poll()

    def lookup(self, username):
        return self.m.lookup(username)

    def start_dm(self, username):
        return self.m.start_dm(username)

    def open_chat(self, chat_id):
        return self.m.open_chat(chat_id)

    def send(self, text, scheme):
        return self.m.send(text, scheme)

    def send_file(self, name, data_b64, mime, scheme):
        return self.m.send_file(name, data_b64, mime, scheme)

    def xftp_begin(self, name, size, mime):
        return self.m.xftp_begin(name, size, mime)

    def xftp_push(self, file_id, data_b64):
        return self.m.xftp_push(file_id, data_b64)

    def xftp_finish(self, file_id):
        return self.m.xftp_finish(file_id)

    def xftp_reconcile_commit(self, file_id):
        return self.m.xftp_reconcile_commit(file_id)

    def list_pending_xftp(self):
        return self.m.list_pending_xftp()

    def xftp_resume(self, file_id, source_b64_prefix=None, source_size=None):
        return self.m.xftp_resume(file_id, source_b64_prefix, source_size)

    def xftp_rebind_begin(self, file_id, source_size=None):
        return self.m.xftp_rebind_begin(file_id, source_size)

    def xftp_rebind_push(self, file_id, data_b64):
        return self.m.xftp_rebind_push(file_id, data_b64)

    def xftp_rebind_finish(self, file_id):
        return self.m.xftp_rebind_finish(file_id)

    def cancel_pending_xftp(self, file_id, revoke_remote=False):
        return self.m.cancel_pending_xftp(file_id, revoke_remote=revoke_remote)

    def download_xftp(self, file_id):
        return self.m.download_xftp(file_id)

    def list_pending_downloads(self):
        return self.m.list_pending_downloads()

    def resume_xftp_download(self, download_id):
        return self.m.resume_xftp_download(download_id)

    def cancel_xftp_download(self, download_id, delete_partial=True):
        return self.m.cancel_xftp_download(
            download_id, delete_partial=bool(delete_partial)
        )

    def export_file(self, digest):
        return self.m.export_file(digest)

    def save_file(self, digest):
        return self.m.save_file(digest)

    def copy_file(self, digest):
        return self.m.copy_file(digest)

    def call_start(self, sdp=None):
        return self.m.call_start(sdp)

    def call_join(self):
        return self.m.call_join()

    def call_signal(self, event, call_id, sdp=None, candidate=None, peer=None):
        return self.m.call_signal(event, call_id, sdp, candidate, peer)

    def call_hangup(self):
        return self.m.call_hangup()

    def create_group(self, title, usernames):
        return self.m.create_group(title, usernames)

    def invite_to_group(self, usernames):
        return self.m.invite_to_group(usernames)

    def remove_from_group(self, usernames):
        return self.m.remove_from_group(usernames)

    def confirm_key(self, username):
        return self.m.confirm_key(username)

    def migrate_to_pq(self, confirm_token=""):
        return self.m.migrate_to_pq(confirm_token)

    def rotate_pq_identity(self, confirm_token="", scope="both"):
        return self.m.rotate_pq_identity(confirm_token, scope=scope)

    def list_pending_outbox(self):
        return self.m.list_pending_outbox()

    def retry_pending_outbox(self, op_key=None):
        return self.m.retry_pending_outbox(op_key)

    def cancel_pending_outbox(self, op_key):
        return self.m.cancel_pending_outbox(op_key)

    def retry_pending_group_ops(self, op_id=None):
        return self.m.retry_pending_group_ops(op_id)

    def retry_pending_membership(self, op_id=None):
        return self.m.retry_pending_membership(op_id)


def run_gui():
    import webview

    messenger = Messenger()
    bridge = JsBridge(messenger)
    url, httpd = _serve_ui()
    window = webview.create_window(
        "Sealed",
        url,
        js_api=bridge,
        width=1120,
        height=740,
        min_size=(880, 580),
        background_color="#0c1117",
    )
    messenger._window = window
    try:
        webview.start()
    finally:
        httpd.shutdown()
