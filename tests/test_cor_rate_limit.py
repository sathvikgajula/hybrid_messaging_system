"""Rate limiter isolation, bounds, and HTTP 429 behavior (no SEALED_TESTING bypass)."""
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import server


class FakeClock:
    def __init__(self, t0=1_700_000_000.0):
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
        server._rate_time = __import__("time").time

    def test_under_limit_and_block(self):
        key = "send:1.2.3.4"
        for _ in range(3):
            self.assertTrue(server._rate_ok(key, 3, 60))
        self.assertFalse(server._rate_ok(key, 3, 60))

    def test_window_recovery(self):
        key = "send:5.6.7.8"
        for _ in range(2):
            self.assertTrue(server._rate_ok(key, 2, 10))
        self.assertFalse(server._rate_ok(key, 2, 10))
        self.clock.advance(11)
        self.assertTrue(server._rate_ok(key, 2, 10))

    def test_independent_ips(self):
        self.assertTrue(server._rate_ok("send:10.0.0.1", 1, 60))
        self.assertTrue(server._rate_ok("send:10.0.0.2", 1, 60))
        self.assertFalse(server._rate_ok("send:10.0.0.1", 1, 60))

    def test_expired_keys_pruned_not_active(self):
        prev = server.MAX_RATE_KEYS
        server.MAX_RATE_KEYS = 3
        try:
            for i in range(3):
                self.assertTrue(server._rate_ok(f"k:{i}", 5, 60))
            self.assertFalse(server._rate_ok("k:new", 5, 60))
            self.clock.advance(61)
            self.assertTrue(server._rate_ok("k:new", 5, 60))
        finally:
            server.MAX_RATE_KEYS = prev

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
        server._rate_time = __import__("time").time

    def test_keys_endpoint_returns_429(self):
        # Exhaust the keys:IP bucket (limit 120/min) via real HTTP path.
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
