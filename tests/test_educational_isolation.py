"""Educational relay startup isolation (COR-08 deployment boundary)."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import server


class TestEducationalStartupGuard(unittest.TestCase):
    def setUp(self):
        self._env = {
            k: os.environ.get(k)
            for k in (
                "SEALED_EDUCATIONAL_RELAY",
                "SEALED_ALLOW_CLASSICAL_MESSAGING",
                "SEALED_ALLOW_CLASSICAL_REGISTER",
                "SEALED_EDU_ROOT",
                "SEALED_DB",
                "SEALED_XFTP_DIR",
                "SEALED_BIND",
            )
        }
        self.tmp = tempfile.mkdtemp()
        self.prod_db = os.path.join(self.tmp, "prod", "messenger.db")
        self.prod_xftp = os.path.join(self.tmp, "prod", "xftp")
        os.makedirs(os.path.dirname(self.prod_db), exist_ok=True)
        os.makedirs(self.prod_xftp, exist_ok=True)
        open(self.prod_db, "a").close()
        self.edu_root = os.path.join(self.tmp, "edu-root")

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _clear(self):
        for k in self._env:
            os.environ.pop(k, None)

    def _patch_prod(self):
        return mock.patch.multiple(
            server,
            _default_prod_db=lambda: server._canon_path(self.prod_db),
            _default_prod_xftp=lambda: server._canon_path(self.prod_xftp),
        )

    def test_production_default_ok(self):
        self._clear()
        server.assert_safe_bind()  # no raise

    def test_messaging_without_educational_refuses(self):
        self._clear()
        os.environ["SEALED_ALLOW_CLASSICAL_MESSAGING"] = "1"
        with self.assertRaises(SystemExit):
            server.assert_safe_bind()

    def test_educational_requires_edu_root_not_substring(self):
        self._clear()
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        # Old substring-only heuristic is insufficient.
        os.environ["SEALED_DB"] = "/tmp/sealed-edu.db"
        os.environ["SEALED_XFTP_DIR"] = "/tmp/sealed-edu-xftp"
        with self.assertRaises(SystemExit) as ctx:
            server.assert_safe_bind()
        self.assertIn("SEALED_EDU_ROOT", str(ctx.exception))

    def test_educational_ok_under_dedicated_root(self):
        self._clear()
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_EDU_ROOT"] = self.edu_root
        os.environ["SEALED_BIND"] = "127.0.0.1"
        with self._patch_prod():
            with mock.patch.object(server.database, "configure"):
                server.assert_safe_bind()
        self.assertTrue(
            os.path.exists(os.path.join(self.edu_root, ".sealed-educational"))
        )
        self.assertTrue(
            server._canon_path(os.environ["SEALED_DB"]).startswith(
                server._canon_path(self.edu_root) + os.sep
            )
        )

    def test_educational_rejects_non_loopback(self):
        self._clear()
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_EDU_ROOT"] = self.edu_root
        os.environ["SEALED_BIND"] = "0.0.0.0"
        with self._patch_prod():
            with self.assertRaises(SystemExit):
                server.assert_safe_bind()

    def test_educational_rejects_path_outside_root(self):
        self._clear()
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_EDU_ROOT"] = self.edu_root
        os.environ["SEALED_DB"] = os.path.join(self.tmp, "outside.db")
        os.environ["SEALED_XFTP_DIR"] = os.path.join(self.edu_root, "xftp")
        os.environ["SEALED_BIND"] = "127.0.0.1"
        with self._patch_prod():
            with self.assertRaises(SystemExit) as ctx:
                server.assert_safe_bind()
        self.assertIn("under SEALED_EDU_ROOT", str(ctx.exception))

    def test_educational_rejects_prod_db_collision(self):
        self._clear()
        # EDU root is parent of production paths — under-root would pass.
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_EDU_ROOT"] = self.tmp
        os.environ["SEALED_DB"] = self.prod_db
        os.environ["SEALED_XFTP_DIR"] = os.path.join(self.tmp, "edu-xftp")
        os.environ["SEALED_BIND"] = "127.0.0.1"
        with self._patch_prod():
            with self.assertRaises(SystemExit) as ctx:
                server.assert_safe_bind()
        self.assertIn("collides", str(ctx.exception).lower())

    def test_symlink_alias_to_prod_xftp_refused(self):
        self._clear()
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_EDU_ROOT"] = self.edu_root
        os.makedirs(self.edu_root, exist_ok=True)
        link = os.path.join(self.edu_root, "xftp-link")
        try:
            os.symlink(self.prod_xftp, link)
        except OSError:
            self.skipTest("symlinks unavailable")
        os.environ["SEALED_XFTP_DIR"] = link
        os.environ["SEALED_BIND"] = "127.0.0.1"
        with self._patch_prod():
            with self.assertRaises(SystemExit) as ctx:
                server.assert_safe_bind()
        # Realpath escapes edu root and/or collides with production XFTP.
        msg = str(ctx.exception).lower()
        self.assertTrue("collides" in msg or "under sealed_edu_root" in msg, msg)


if __name__ == "__main__":
    unittest.main()
