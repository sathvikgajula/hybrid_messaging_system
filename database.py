# database.py
import hashlib
import json
import os
import sqlite3
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.environ.get("SEALED_DB") or os.path.join(BASE_DIR, "messenger.db")

# Bound durable submission-replay rows (COR-04).
# Scoped as msg:<sender>:<recipient> — retention matches MESSAGE_MAX_AGE.
# Capacity is an explicit tiny-deployment guard; fail closed when full.
MAX_REPLAY_ROWS = 100_000

# Lazy initialization: do not create/migrate the DB at import time so
# educational/operational configuration guards can reject invalid setups
# before any storage mutation (COR edu startup isolation).
_initialized = False


def configure(db_path):
    global DB_NAME, _initialized
    DB_NAME = db_path
    _initialized = False
    init_db()


def ensure_db():
    """Initialize schema on first use (idempotent CREATE IF NOT EXISTS)."""
    if not _initialized:
        init_db()


def init_db():
    global _initialized
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute(
            """CREATE TABLE IF NOT EXISTS users
               (username TEXT PRIMARY KEY,
                public_keys TEXT NOT NULL,
                identity_sig TEXT NOT NULL DEFAULT '',
                identity_version INTEGER NOT NULL DEFAULT 1)"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS messages
               (id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient TEXT NOT NULL,
                sender TEXT NOT NULL,
                encrypted_data TEXT NOT NULL,
                created_at INTEGER NOT NULL DEFAULT 0,
                payload_sha256 TEXT NOT NULL DEFAULT '',
                payload_bytes INTEGER NOT NULL DEFAULT 0)"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS replay_nonces
               (scope TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                payload_sha256 TEXT NOT NULL DEFAULT '',
                message_id INTEGER,
                PRIMARY KEY (scope, nonce))"""
        )
        # Migrate legacy schemas before creating indexes that reference new columns.
        for stmt in (
            "ALTER TABLE users ADD COLUMN identity_sig TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE users ADD COLUMN identity_version INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE messages ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE messages ADD COLUMN payload_sha256 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE messages ADD COLUMN payload_bytes INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE replay_nonces ADD COLUMN payload_sha256 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE replay_nonces ADD COLUMN message_id INTEGER",
        ):
            try:
                c.execute(stmt)
            except sqlite3.OperationalError:
                pass
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_replay_expires ON replay_nonces(expires_at)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_messages_recipient_id ON messages(recipient, id)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at)"
        )
        conn.commit()
    _initialized = True


def _connect():
    ensure_db()
    return sqlite3.connect(DB_NAME)


def register_user_db(username, pub_keys_dict, identity_sig):
    try:
        with _connect() as conn:
            conn.execute(
                """INSERT INTO users (username, public_keys, identity_sig, identity_version)
                   VALUES (?, ?, ?, 1)""",
                (username, json.dumps(pub_keys_dict), identity_sig),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def replace_user_keys(username, pub_keys_dict, identity_sig):
    """Atomic identity replacement for authenticated migration (COR-06)."""
    with _connect() as conn:
        cur = conn.execute(
            """UPDATE users SET public_keys=?, identity_sig=?,
               identity_version=identity_version+1 WHERE username=?""",
            (json.dumps(pub_keys_dict), identity_sig, username),
        )
        conn.commit()
        return int(cur.rowcount or 0) == 1


def replace_user_keys_if(username, expected_sig, pub_keys_dict, identity_sig):
    """Conditional identity replacement bound to expected identity_sig."""
    with _connect() as conn:
        cur = conn.execute(
            """UPDATE users SET public_keys=?, identity_sig=?,
               identity_version=identity_version+1
               WHERE username=? AND identity_sig=?""",
            (json.dumps(pub_keys_dict), identity_sig, username, expected_sig),
        )
        conn.commit()
        return int(cur.rowcount or 0) == 1


def get_user_bundle(username):
    with _connect() as conn:
        c = conn.cursor()
        c.execute(
            """SELECT public_keys, identity_sig, identity_version
               FROM users WHERE username=?""",
            (username,),
        )
        result = c.fetchone()
    if not result:
        return None
    return {
        "username": username,
        "public_keys": json.loads(result[0]),
        "identity_sig": result[1],
        "identity_version": int(result[2] or 1),
    }


def get_public_keys(username):
    bundle = get_user_bundle(username)
    return bundle["public_keys"] if bundle else None


def get_identity_version(username):
    bundle = get_user_bundle(username)
    return int(bundle["identity_version"]) if bundle else None


class ReplayConflict(Exception):
    """Authenticated message identity was already accepted with different content."""


class ReplayDuplicate(Exception):
    """Identical previously accepted submission (idempotent)."""

    def __init__(self, message_id):
        super().__init__("duplicate accepted envelope")
        self.message_id = int(message_id)


def store_message(sender, recipient, encrypted_data):
    blob = json.dumps(encrypted_data)
    digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
    now = int(time.time())
    with _connect() as conn:
        cur = conn.execute(
            """INSERT INTO messages
               (sender, recipient, encrypted_data, created_at, payload_sha256, payload_bytes)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (sender, recipient, blob, now, digest, len(blob)),
        )
        conn.commit()
        return int(cur.lastrowid)


def _msg_replay_scope(sender, recipient):
    return f"msg:{sender}:{recipient}"


def lookup_accepted_replay(sender, recipient, replay_nonce, encrypted_data):
    """Return message_id for an identical prior accept, else None.

    Raises ReplayConflict when the nonce was accepted with different content.
    """
    if not isinstance(replay_nonce, str) or not (16 <= len(replay_nonce) <= 128):
        return None
    blob = json.dumps(encrypted_data)
    digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
    scope = _msg_replay_scope(sender, recipient)
    with _connect() as conn:
        row = conn.execute(
            """SELECT payload_sha256, message_id FROM replay_nonces
               WHERE scope=? AND nonce=?""",
            (scope, replay_nonce),
        ).fetchone()
    if not row:
        return None
    if row[0] == digest and row[1]:
        return int(row[1])
    raise ReplayConflict("Replayed envelope")


def accept_message(sender, recipient, encrypted_data, replay_nonce, *, ttl_seconds):
    """Atomically claim submission replay + durably queue.

    Returns message id. Identical retry of an accepted envelope raises ReplayDuplicate
    with the original message_id (idempotent), even when replay capacity is saturated.
    Conflicting content raises ReplayConflict.
    """
    if not isinstance(replay_nonce, str) or not (16 <= len(replay_nonce) <= 128):
        raise ValueError("Bad message nonce")
    now = int(time.time())
    expires = now + max(1, int(ttl_seconds))
    blob = json.dumps(encrypted_data)
    digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
    scope = _msg_replay_scope(sender, recipient)
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM replay_nonces WHERE expires_at < ?", (now,))
        # Expire stale queued messages using the same retention window.
        # created_at=0 means unknown legacy time — never silently delete those rows.
        conn.execute(
            "DELETE FROM messages WHERE created_at > 0 AND created_at < ?",
            (now - max(1, int(ttl_seconds)),),
        )
        existing = conn.execute(
            """SELECT payload_sha256, message_id FROM replay_nonces
               WHERE scope=? AND nonce=?""",
            (scope, replay_nonce),
        ).fetchone()
        if existing:
            conn.rollback()
            if existing[0] == digest and existing[1]:
                raise ReplayDuplicate(existing[1]) from None
            raise ReplayConflict("Replayed envelope") from None
        count = conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0]
        if int(count or 0) >= MAX_REPLAY_ROWS:
            conn.rollback()
            raise ValueError("Replay capacity exhausted")
        conn.execute(
            """INSERT INTO replay_nonces
               (scope, nonce, expires_at, payload_sha256, message_id)
               VALUES (?, ?, ?, ?, NULL)""",
            (scope, replay_nonce, expires, digest),
        )
        cur = conn.execute(
            """INSERT INTO messages
               (sender, recipient, encrypted_data, created_at, payload_sha256, payload_bytes)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (sender, recipient, blob, now, digest, len(blob)),
        )
        mid = int(cur.lastrowid)
        conn.execute(
            """UPDATE replay_nonces SET message_id=? WHERE scope=? AND nonce=?""",
            (mid, scope, replay_nonce),
        )
        conn.commit()
        return mid


def fetch_messages_page(
    recipient,
    *,
    after_id=0,
    limit=50,
    max_bytes=2_000_000,
):
    """Bounded non-destructive inbox page with accurate has_more.

    Iterates the cursor one row at a time so peak memory tracks the page budget,
    not an oversized prefetch of ciphertext.
    """
    try:
        after_id = int(after_id or 0)
    except (TypeError, ValueError):
        after_id = 0
    try:
        limit = max(1, min(int(limit or 50), 100))
    except (TypeError, ValueError):
        limit = 50
    try:
        max_bytes = max(4096, min(int(max_bytes or 2_000_000), 8_000_000))
    except (TypeError, ValueError):
        max_bytes = 2_000_000

    out = []
    total = 0
    last_id = after_id
    stopped_early = False
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(
            """SELECT id, sender, encrypted_data, payload_bytes FROM messages
               WHERE recipient=? AND id>? ORDER BY id ASC""",
            (recipient, after_id),
        )
        while True:
            row = cur.fetchone()
            if row is None:
                break
            size = int(row["payload_bytes"] or 0) or len(row["encrypted_data"] or "")
            if out and (len(out) >= limit or total + size > max_bytes):
                stopped_early = True
                break
            payload = json.loads(row["encrypted_data"])
            out.append({"id": int(row["id"]), "from": row["sender"], "payload": payload})
            total += size
            last_id = int(row["id"])
            if len(out) == 1 and size > max_bytes:
                # Single oversize valid envelope — deliver alone.
                nxt = cur.fetchone()
                stopped_early = nxt is not None
                break
            if len(out) >= limit:
                nxt = cur.fetchone()
                stopped_early = nxt is not None
                break
    return {
        "messages": out,
        "next_after_id": last_id,
        "has_more": stopped_early,
    }


def fetch_messages(recipient, consume=False, *, after_id=0, limit=50, max_bytes=2_000_000):
    """Compatibility wrapper returning only the message list.

    When consume=True, only the returned page ids are deleted — never the
    entire recipient inbox (bounded-page safety).
    """
    page = fetch_messages_page(
        recipient, after_id=after_id, limit=limit, max_bytes=max_bytes
    )
    if consume and page["messages"]:
        ack_messages(recipient, [m["id"] for m in page["messages"]])
    return page["messages"]


def expire_messages(max_age_seconds):
    """Delete queued messages older than retention. Returns deleted count.

    Rows with created_at=0 (legacy / unknown creation time) are retained until
    an explicit operator migration stamps them; silent deletion is forbidden.
    """
    cutoff = int(time.time()) - max(1, int(max_age_seconds))
    with _connect() as conn:
        cur = conn.execute(
            "DELETE FROM messages WHERE created_at > 0 AND created_at < ?",
            (cutoff,),
        )
        conn.commit()
        return int(cur.rowcount or 0)


def stamp_unknown_created_at(now=None):
    """Operator migration: assign created_at to legacy rows with created_at=0.

    Call explicitly during upgrades; never invoked by expire_messages.
    Returns number of stamped rows.
    """
    ts = int(now if now is not None else time.time())
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE messages SET created_at=? WHERE created_at=0 OR created_at IS NULL",
            (ts,),
        )
        conn.commit()
        return int(cur.rowcount or 0)


def ack_messages(recipient, message_ids):
    """Delete only the given message ids belonging to recipient. Returns deleted count."""
    ids = []
    for raw in message_ids or []:
        try:
            mid = int(raw)
        except (TypeError, ValueError):
            continue
        if mid > 0:
            ids.append(mid)
    ids = list(dict.fromkeys(ids))[:400]
    if not ids:
        return 0
    placeholders = ",".join("?" * len(ids))
    with _connect() as conn:
        cur = conn.execute(
            f"DELETE FROM messages WHERE recipient=? AND id IN ({placeholders})",
            [recipient, *ids],
        )
        conn.commit()
        return int(cur.rowcount or 0)


def inbox_usage(recipient):
    with _connect() as conn:
        c = conn.cursor()
        c.execute(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(encrypted_data)), 0) FROM messages WHERE recipient=?",
            (recipient,),
        )
        count, nbytes = c.fetchone()
    return int(count or 0), int(nbytes or 0)


def claim_replay_nonce(scope, nonce, ttl_seconds):
    """Return True if nonce is fresh for scope; persist until expiry. Survives restart.

    Fail closed at capacity: do not evict unexpired rows (would reopen the window).
    """
    if not isinstance(scope, str) or not isinstance(nonce, str):
        return False
    if not (16 <= len(nonce) <= 128):
        return False
    now = int(time.time())
    expires = now + max(1, int(ttl_seconds))
    with _connect() as conn:
        conn.execute("DELETE FROM replay_nonces WHERE expires_at < ?", (now,))
        count = conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0]
        if int(count or 0) >= MAX_REPLAY_ROWS:
            conn.commit()
            return False
        try:
            conn.execute(
                "INSERT INTO replay_nonces (scope, nonce, expires_at) VALUES (?, ?, ?)",
                (scope, nonce, expires),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            conn.commit()
            return False
