"""Verify durable boundaries using fresh processes and isolated synthetic directories."""
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

FIXTURE = sys.argv.pop(1)
MARKERS = (b"synthetic-vault-state-never-on-disk-in-clear", b"synthetic-exact-wire-image-test-only",
           b"synthetic-local-history-never-on-disk-in-clear")


class VaultRestarts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        # macOS /var is a symlink; resolve the trusted test parent, not the
        # vault path itself. SQLCipher's NOFOLLOW remains enabled.
        self.root = Path(temp.name).resolve() / "vault"
        self.run_op("init")

    def run_op(self, op, expected=0, crash=None, root=None):
        env = os.environ.copy()
        env.pop("SEALED_TEST_CRASH_AT", None)
        if crash:
            env["SEALED_TEST_CRASH_AT"] = crash
        p = subprocess.run([FIXTURE, op, root or self.root], env=env, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, expected, (op, p.stderr))
        return p.stdout.decode().strip()

    def status(self, s):
        self.assertEqual(self.run_op("status"), s)

    def opaque(self, path):
        raw = path.read_bytes()
        self.assertGreater(len(raw), 32)
        self.assertFalse(raw.startswith(b"SQLite format 3"))
        for marker in MARKERS:
            self.assertNotIn(marker, raw)

    def test_outbox_restart_and_bounds(self):
        self.run_op("confirm", 1)  # unknown receipt must not invent a delivery
        self.run_op("send", 71, "outgoing-before-insert")
        self.status("0,0,0,0,0,0")
        self.run_op("byte-limit", 1)
        self.run_op("send", 71, "outgoing-after-commit")
        self.opaque(self.root / "active.db-wal")
        self.status("1,0,1,1,0,0")
        self.run_op("other-send", 1)  # capacity, no eviction or revision increment
        self.run_op("send", 1)
        self.run_op("confirm")
        self.run_op("confirm")
        self.run_op("reuse", 1)
        self.run_op("stale", 1)
        self.status("1,0,0,0,0,0")

    def test_cross_vault_commit_boundaries(self):
        self.run_op("receive", 71, "incoming-before-handoff")
        self.status("0,0,0,0,0,0")
        self.run_op("finish", 1)
        self.run_op("receive", 71, "handoff-durable")
        self.opaque(self.root / "active.db-wal")
        self.status("0,1,0,0,1,0")
        self.run_op("receive")  # repeated verified wire, same op, no second state change
        self.run_op("collision", 1)
        self.run_op("finish", 71, "history-durable")
        self.opaque(self.root / "history.db-wal")
        self.status("0,1,0,0,1,1")
        self.run_op("finish", 71, "ack-durable")
        self.status("0,1,0,0,0,1")
        self.run_op("finish")
        self.run_op("receive")
        self.status("0,1,0,0,0,1")

    def test_history_only_encrypted_backup_and_roles(self):
        self.run_op("send")
        self.run_op("receive")
        self.run_op("finish")
        self.run_op("backup")
        snapshot = self.root / "snapshot"
        self.run_op("check-backup", root=snapshot)
        self.run_op("backup", 1)  # never overwrite
        for db in (self.root/"active.db", self.root/"history.db", snapshot/"history-backup.db"):
            self.opaque(db)
            with self.assertRaises(sqlite3.DatabaseError):
                conn = sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True)
                try:
                    conn.execute("select * from sqlite_schema").fetchall()
                finally:
                    conn.close()
        self.run_op("wrong-key", 1)
        self.run_op("init", 1)
        self.run_op("same-key", 1, root=self.root/"invalid")
        other = self.root/"other"
        self.run_op("init", root=other)
        (other/"history.db").replace(self.root/"history.db")  # correct key, wrong vault pairing
        self.run_op("status", 1)

    def test_migration_and_unsupported_schema(self):
        self.run_op("send")
        self.run_op("v1-fixture")
        self.status("1,0,1,1,0,0")
        self.run_op("future-fixture")
        self.run_op("status", 1)

    def test_tampered_page_and_symlink_are_not_opened(self):
        self.run_op("send")
        db = self.root / "active.db"
        target = self.root / "moved.db"
        db.rename(target)
        db.symlink_to(target)
        self.run_op("status", 1)
        db.unlink()
        target.rename(db)
        with db.open("r+b") as f:
            f.seek(96)
            byte = f.read(1)
            self.assertEqual(len(byte), 1)
            f.seek(96)
            f.write(bytes([byte[0] ^ 1]))
        self.run_op("status", 1)

    def test_competing_writers_and_repeated_delivery(self):
        def race(op, expected):
            processes = [subprocess.Popen([FIXTURE, op, self.root], stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE) for _ in range(3)]
            for p in processes:
                p.communicate(timeout=15)
            self.assertEqual(sorted(p.returncode for p in processes), expected)
        race("send", [0,1,1])
        race("receive", [0,0,0])
        race("finish", [0,0,0])
        self.status("1,1,1,1,0,1")

    def test_one_time_slot_restart_and_distinct_claims(self):
        # A crash before commit does not burn the slot. Once A's handoff is
        # durable, B cannot consume it, even with queue capacity available.
        self.run_op("claim-b", 71, "incoming-before-handoff")
        self.run_op("claim-a", 71, "handoff-durable")
        self.run_op("claim-b", 1)
        self.run_op("claim-a")
        self.run_op("finish")
        self.run_op("claim-b", 1)
        self.status("0,1,0,0,0,1")
        race_root = self.root / "race"
        self.run_op("init", root=race_root)
        actions = ["claim-a","claim-b"]
        procs = [subprocess.Popen([FIXTURE, action, race_root], stderr=subprocess.PIPE) for action in actions]
        for p in procs:
            p.communicate(timeout=15)
        results = [p.returncode for p in procs]
        self.assertEqual(sorted(results), [0,1])
        for action, code in zip(actions, results):
            self.run_op(action, code, root=race_root)

    def test_import_fresh_trust_crash_boundaries(self):
        # Create a backup from the source vault.
        self.run_op("receive")
        self.run_op("finish")
        self.run_op("backup")
        # Create a separate destination vault with a locally trusted contact.
        dest = self.root / "dest"
        self.run_op("init", root=dest)
        self.run_op("seed-contact", root=dest)
        (dest / "snapshot").mkdir()
        (dest / "snapshot" / "history-backup.db").write_bytes(
            (self.root / "snapshot" / "history-backup.db").read_bytes()
        )
        self.assertEqual(self.run_op("import-status", root=dest), "1,1,0,0,0")
        # Crash right after Phase 1: contact trust is ALREADY stripped (0) and import is incomplete (1).
        self.run_op("import-fresh", 71, "import-after-phase1", root=dest)
        self.assertEqual(self.run_op("import-status", root=dest), "1,0,1,1,0")
        # Crash right after Phase 2: history row is durable (1), trust stays 0, import still incomplete (1).
        self.run_op("import-fresh", 71, "import-after-phase2", root=dest)
        self.assertEqual(self.run_op("import-status", root=dest), "1,0,1,1,1")
        # Final recovery completes Phase 3 cleanly; subsequent replay is idempotent.
        self.run_op("import-fresh", 0, None, root=dest)
        self.assertEqual(self.run_op("import-status", root=dest), "1,0,0,1,1")
        self.run_op("import-fresh", 0, None, root=dest)
        self.assertEqual(self.run_op("import-status", root=dest), "1,0,0,1,1")

    def test_identity_link_and_rotation_crash_and_race_boundaries(self):
        # 1. Root approval crash boundaries + idempotent retry.
        self.run_op("seed-identity")
        self.run_op("send")  # ensure pending outbox survives all identity transitions
        self.assertEqual(self.run_op("identity-status"), f"1,{0xd1},0,1,0,1")
        self.run_op("approve-a", 71, "approve-before-commit")
        self.assertEqual(self.run_op("identity-status"), f"1,{0xd1},0,1,0,1")
        self.run_op("approve-a", 71, "approve-after-commit")
        self.assertEqual(self.run_op("identity-status"), f"1,{0xd1},0,2,0,1")
        self.run_op("approve-a", 0)  # idempotent retry after crash
        self.run_op("approve-b", 1)  # admission cap=2 refuses third active device

        # 2. Concurrent multi-process approval race against admission cap=2: exactly 1 wins.
        race_root = self.root / "approve-race"
        self.run_op("init", root=race_root)
        self.run_op("seed-identity", root=race_root)
        procs = [
            subprocess.Popen([FIXTURE, op, race_root], stderr=subprocess.PIPE)
            for op in ("approve-a", "approve-b", "approve-c")
        ]
        for p in procs:
            p.communicate(timeout=15)
        self.assertEqual(sorted(p.returncode for p in procs), [0, 1, 1])
        self.assertEqual(self.run_op("identity-status", root=race_root), f"1,{0xd1},0,2,0,0")

        # 3. Pending device finalization crash boundaries + idempotent retry.
        pend_root = self.root / "pend-link"
        self.run_op("init", root=pend_root)
        self.run_op("seed-pending-link", root=pend_root)
        self.assertEqual(self.run_op("identity-status", root=pend_root), "0,0,1,0,0,0")
        self.run_op("finalize-link", 71, "finalize-link-before-commit", root=pend_root)
        self.assertEqual(self.run_op("identity-status", root=pend_root), "0,0,1,0,0,0")
        self.run_op("finalize-link", 71, "finalize-link-after-commit", root=pend_root)
        self.assertEqual(self.run_op("identity-status", root=pend_root), f"1,{0xe2},0,1,0,0")
        self.run_op("finalize-link", 0, None, root=pend_root)  # idempotent retry

        # 4. Atomic device rotation crash boundaries preserving pending outbox.
        self.run_op("rotate-dev", 71, "rotate-before-commit")
        self.assertEqual(self.run_op("identity-status"), f"1,{0xd1},0,2,0,1")
        self.run_op("rotate-dev", 71, "rotate-after-commit")
        self.assertEqual(self.run_op("identity-status"), f"1,{0xd2},0,2,1,1")
        self.run_op("rotate-dev", 1)  # stale old_id refused after commit!


if __name__ == "__main__":
    unittest.main(verbosity=2)
