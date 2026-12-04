"""Educational relay startup isolation (COR-08 deployment boundary)."""
import os
import sys
import unittest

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
                "SEALED_DB",
                "SEALED_XFTP_DIR",
                "SEALED_BIND",
            )
        }

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _clear(self):
        for k in self._env:
            os.environ.pop(k, None)

    def test_production_default_ok(self):
        self._clear()
        server.assert_safe_bind()  # no raise

    def test_messaging_without_educational_refuses(self):
        self._clear()
        os.environ["SEALED_ALLOW_CLASSICAL_MESSAGING"] = "1"
        with self.assertRaises(SystemExit):
            server.assert_safe_bind()

    def test_educational_requires_dedicated_paths_and_loopback(self):
        self._clear()
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_DB"] = "/tmp/messenger.db"
        os.environ["SEALED_XFTP_DIR"] = "/tmp/xftp"
        with self.assertRaises(SystemExit):
            server.assert_safe_bind()
        os.environ["SEALED_DB"] = "/tmp/sealed-edu.db"
        os.environ["SEALED_XFTP_DIR"] = "/tmp/sealed-edu-xftp"
        os.environ["SEALED_BIND"] = "0.0.0.0"
        with self.assertRaises(SystemExit):
            server.assert_safe_bind()
        os.environ["SEALED_BIND"] = "127.0.0.1"
        server.assert_safe_bind()


if __name__ == "__main__":
    unittest.main()
