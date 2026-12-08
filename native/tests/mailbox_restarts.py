"""Subprocess crash-boundary and multi-process concurrency tests for transactional mailbox."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

FIXTURE = sys.argv.pop(1)


class MailboxRestarts(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.root = self.base / "node"

    def run_op(self, op, expected=0, crash=None, extra=None):
        env = os.environ.copy()
        env.pop("SEALED_MAILBOX_CRASH_AT", None)
        if crash:
            env["SEALED_MAILBOX_CRASH_AT"] = crash
        cmd = [FIXTURE, op, str(self.root)] + (extra or [])
        p = subprocess.run(cmd, env=env, capture_output=True, timeout=20)
        self.assertEqual(p.returncode, expected, (op, crash, p.stderr.decode()))
        return p.stdout.decode().strip()

    def test_crash_boundaries_and_final_budget_retry(self):
        self.run_op("provision")
        # Crash after DB staging reservation: restart must roll back staged row & refund budget!
        self.run_op("put", 71, "mailbox-after-stage-db")
        self.assertEqual(self.run_op("status"), "0,0,0,0,0")
        # Crash after writing staging file: restart sweeps staging & refunds budget!
        self.run_op("put", 71, "mailbox-after-stage-file")
        self.assertEqual(self.run_op("status"), "0,0,0,0,0")
        # Crash after publishing file but before committing receipt: restart sweeps orphan file & refunds budget!
        self.run_op("put", 71, "mailbox-after-publish-file")
        self.assertEqual(self.run_op("status"), "0,0,0,0,0")
        self.run_op("get", 1)  # unpublished object never served
        # Normal put succeeds and consumes final budget (1 of 1); exact retry at 0 budget MUST succeed!
        self.run_op("put", 0)
        self.assertEqual(self.run_op("status"), "1,40,1,0,0")
        self.run_op("put", 0)
        self.assertEqual(self.run_op("status"), "1,40,1,0,1")
        # Crash mid-delete (after state='deleting' committed): restart finishes unlink & drops row!
        self.run_op("remove", 71, "mailbox-after-delete-mark")
        self.run_op("get", 1)
        self.assertEqual(self.run_op("status"), "0,0,1,0,1")

    def test_multiprocess_get_budget_no_double_spend(self):
        self.run_op("provision")
        self.run_op("put", 0)
        # Spawn 4 concurrent OS processes racing on get with get_budget=1.
        procs = [
            subprocess.Popen([FIXTURE, "get", str(self.root)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for _ in range(4)
        ]
        codes = []
        for p in procs:
            p.communicate(timeout=20)
            codes.append(p.returncode)
        self.assertEqual(sorted(codes), [0, 1, 1, 1], f"expected exactly 1 get success, got {codes}")
        self.assertEqual(self.run_op("status"), "1,40,1,1,0")

    def test_multiprocess_quota_isolation(self):
        self.run_op("provision-race-objects")
        # 4 distinct objects racing under max_objects=1 -> exactly 1 accepted, 3 denied.
        procs = [
            subprocess.Popen(
                [FIXTURE, "put-i", str(self.root), str(i)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            for i in range(1, 5)
        ]
        codes = []
        for p in procs:
            p.communicate(timeout=20)
            codes.append(p.returncode)
        self.assertEqual(sorted(codes), [0, 1, 1, 1], f"expected exactly 1 quota winner, got {codes}")
        self.assertEqual(self.run_op("status"), "1,40,1,0,0")

    def test_cross_process_revocation(self):
        self.run_op("provision")
        self.run_op("put", 0)
        self.run_op("revoke", 0)
        self.run_op("get", 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
