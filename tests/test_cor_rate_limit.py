"""Rate limiter isolation, mixed-window cleanup, and HTTP 429 behavior."""
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import server


class FakeClock:
    def __init__(self, t0=1_000.0):
        self.t = float(t0)

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += float(seconds)


class TestRateLimiterUnit(unittest.TestCase):
    def setUp(self):
        server.reset_rate_limits()
        self.clock = FakeClock()
        server._rate_time = self.clock

    def tearDown(self):
        server.reset_rate_limits()
        server._rate_time = __import__("time").monotonic

    def test_under_limit_and_block(self):
        key = "send:1.2.3.4"
        for _ in range(3):
            self.assertTrue(server._rate_ok(key, 3, 60))
        self.assertFalse(server._rate_ok(key, 3, 60))

    def test_mixed_window_cleanup_preserves_long(self):
        # Long-lived migration bucket.
        self.assertTrue(server._rate_ok("mig:10.0.0.1", 2, 3600))
        # Fill capacity with short-window keys, then expire them.
        prev = server.MAX_RATE_KEYS
        server.MAX_RATE_KEYS = 3
        try:
            self.assertTrue(server._rate_ok("send:a", 5, 10))
            self.assertTrue(server._rate_ok("send:b", 5, 10))
            # At capacity (mig + a + b). New key fails closed while all active.
            self.assertFalse(server._rate_ok("send:c", 5, 10))
            # Expire only short windows; migration window must remain.
            self.clock.advance(11)
            self.assertTrue(server._rate_ok("send:c", 5, 10))
            # Long-window counter still active — second mig hit within window.
            self.assertTrue(server._rate_ok("mig:10.0.0.1", 2, 3600))
            self.assertFalse(server._rate_ok("mig:10.0.0.1", 2, 3600))
        finally:
            server.MAX_RATE_KEYS = prev

    def test_short_expires_independently(self):
        self.assertTrue(server._rate_ok("short:1", 1, 10))
        self.assertTrue(server._rate_ok("long:1", 1, 100))
        self.assertFalse(server._rate_ok("short:1", 1, 10))
        self.clock.advance(11)
        self.assertTrue(server._rate_ok("short:1", 1, 10))
        self.assertFalse(server._rate_ok("long:1", 1, 100))

    def test_concurrent_hits(self):
        key = "send:conc"
        hits = []

        def worker():
            hits.append(server._rate_ok(key, 50, 60))

        threads = [threading.Thread(target=worker) for _ in range(80)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(1 for h in hits if h), 50)
        self.assertEqual(sum(1 for h in hits if not h), 30)


class TestRateLimitHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)

    def setUp(self):
        server.reset_rate_limits()

    def tearDown(self):
        server.reset_rate_limits()
        server._rate_time = __import__("time").monotonic

    def test_keys_endpoint_returns_429(self):
        saw_429 = False
        for _ in range(130):
            resp = self.client.get("/keys/nouser")
            if resp.status_code == 429:
                saw_429 = True
                break
        self.assertTrue(saw_429)


class TestNoSealedTestingBypass(unittest.TestCase):
    def test_env_bypass_removed(self):
        import inspect

        src = inspect.getsource(server._rate_ok)
        self.assertNotIn("SEALED_TESTING", src)
        self.assertNotIn("SEALED_TESTING", open(server.__file__).read())


if __name__ == "__main__":
    unittest.main()
