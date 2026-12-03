# database.py
import sqlite3
import json
import os
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.environ.get("SEALED_DB") or os.path.join(BASE_DIR, "messenger.db")

# Bound durable submission-replay rows (COR-04).
MAX_REPLAY_ROWS = 100_000


def configure(db_path):
    global DB_NAME
    DB_NAME = db_path
    init_db()


def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users
                     (username TEXT PRIMARY KEY,
                      public_keys TEXT NOT NULL,
                      identity_sig TEXT NOT NULL DEFAULT '')''')
        c.execute('''CREATE TABLE IF NOT EXISTS messages
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      recipient TEXT NOT NULL,
                      sender TEXT NOT NULL,
                      encrypted_data TEXT NOT NULL)''')
        c.execute(
            '''CREATE TABLE IF NOT EXISTS replay_nonces
               (scope TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (scope, nonce))'''
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_replay_expires ON replay_nonces(expires_at)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient)"
        )
        try:
            c.execute("ALTER TABLE users ADD COLUMN identity_sig TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError:
            pass
        conn.commit()


def register_user_db(username, pub_keys_dict, identity_sig):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            conn.execute(
                "INSERT INTO users (username, public_keys, identity_sig) VALUES (?, ?, ?)",
                (username, json.dumps(pub_keys_dict), identity_sig)
            )
        return True
    except sqlite3.IntegrityError:
        return False


def replace_user_keys(username, pub_keys_dict, identity_sig):
    """Atomic identity replacement for authenticated migration (COR-06)."""
    with sqlite3.connect(DB_NAME) as conn:
        cur = conn.execute(
            "UPDATE users SET public_keys=?, identity_sig=? WHERE username=?",
            (json.dumps(pub_keys_dict), identity_sig, username),
        )
        conn.commit()
        return int(cur.rowcount or 0) == 1


def get_user_bundle(username):
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute(
            "SELECT public_keys, identity_sig FROM users WHERE username=?",
            (username,),
        )
        result = c.fetchone()
    if not result:
        return None
    return {
        "username": username,
        "public_keys": json.loads(result[0]),
        "identity_sig": result[1],
    }


def get_public_keys(username):
    bundle = get_user_bundle(username)
    return bundle["public_keys"] if bundle else None


def store_message(sender, recipient, encrypted_data):
    with sqlite3.connect(DB_NAME) as conn:
        conn.execute(
            "INSERT INTO messages (sender, recipient, encrypted_data) VALUES (?, ?, ?)",
            (sender, recipient, json.dumps(encrypted_data))
        )


def fetch_messages(recipient, consume=False):
    """Return queued messages. consume=True is legacy destructive fetch (avoid for delivery)."""
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute(
            "SELECT id, sender, encrypted_data FROM messages WHERE recipient=? ORDER BY id ASC",
            (recipient,),
        )
        rows = c.fetchall()
        if consume:
            c.execute("DELETE FROM messages WHERE recipient=?", (recipient,))
            conn.commit()
    return [
        {"id": int(r[0]), "from": r[1], "payload": json.loads(r[2])}
        for r in rows
    ]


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
    # Deduplicate while preserving order bound.
    ids = list(dict.fromkeys(ids))[:400]
    if not ids:
        return 0
    placeholders = ",".join("?" * len(ids))
    with sqlite3.connect(DB_NAME) as conn:
        cur = conn.execute(
            f"DELETE FROM messages WHERE recipient=? AND id IN ({placeholders})",
            [recipient, *ids],
        )
        conn.commit()
        return int(cur.rowcount or 0)


def inbox_usage(recipient):
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(encrypted_data)), 0) FROM messages WHERE recipient=?",
            (recipient,),
        )
        count, nbytes = c.fetchone()
    return int(count or 0), int(nbytes or 0)


def claim_replay_nonce(scope, nonce, ttl_seconds):
    """Return True if nonce is fresh for scope; persist until expiry. Survives restart."""
    if not isinstance(scope, str) or not isinstance(nonce, str):
        return False
    if not (16 <= len(nonce) <= 128):
        return False
    now = int(time.time())
    expires = now + max(1, int(ttl_seconds))
    with sqlite3.connect(DB_NAME) as conn:
        conn.execute("DELETE FROM replay_nonces WHERE expires_at < ?", (now,))
        # Bound table size: drop oldest expirations if over cap.
        count = conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0]
        if count >= MAX_REPLAY_ROWS:
            overflow = count - MAX_REPLAY_ROWS + 1
            conn.execute(
                """DELETE FROM replay_nonces WHERE rowid IN (
                     SELECT rowid FROM replay_nonces ORDER BY expires_at ASC LIMIT ?
                   )""",
                (overflow,),
            )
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


init_db()
