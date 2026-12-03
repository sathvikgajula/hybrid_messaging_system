"""Relay DoS / wire-size bounds for PQ material (PQC-M06-01)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_auth
import pq_identity
import protocol
import server


class TestRelayBounds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)
        cls.identity = pq_identity.generate_pq_identity()
        cls.bundle = pq_identity.sign_identity_bundle("boundpq", cls.identity)
        reg = cls.client.post(
            "/register",
            json={
                "username": "boundpq",
                "public_keys": cls.bundle,
                "identity_sig": cls.bundle["signature"],
            },
        )
        assert reg.status_code == 200, reg.text

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.tmp.name)

    def test_measured_pq_auth_within_cap(self):
        auth = pq_auth.auth_payload(
            "boundpq", self.identity["sig"]["secret_seed"], purpose="inbox"
        )
        self.assertLessEqual(len(auth["signature"]), server.MAX_AUTH_SIGNATURE_B64)
        resp = self.client.post("/inbox", json=auth)
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_oversized_auth_signature_rejected(self):
        auth = pq_auth.auth_payload(
            "boundpq", self.identity["sig"]["secret_seed"], purpose="inbox"
        )
        auth["signature"] = "A" * (server.MAX_AUTH_SIGNATURE_B64 + 1)
        resp = self.client.post("/inbox", json=auth)
        self.assertEqual(resp.status_code, 422)

    def test_oversized_register_bundle_rejected(self):
        huge = dict(self.bundle)
        huge["padding"] = "x" * (server.MAX_PUBLIC_KEYS_JSON + 1000)
        resp = self.client.post(
            "/register",
            json={
                "username": "hugepqxx",
                "public_keys": huge,
                "identity_sig": self.bundle["signature"],
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("too large", resp.json()["detail"])

    def test_legitimate_pq_bundle_within_cap(self):
        import json

        self.assertLessEqual(
            len(json.dumps(self.bundle, separators=(",", ":"))),
            server.MAX_PUBLIC_KEYS_JSON,
        )

    def test_auth_caps_admit_mldsa65(self):
        # Documented sizes from crypto_backend suite constants.
        from crypto_backend import SEALED_PQ_V1
        import base64

        b64_len = len(base64.b64encode(b"\x00" * SEALED_PQ_V1.sig_signature_bytes))
        self.assertLessEqual(b64_len, server.MAX_AUTH_SIGNATURE_B64)
        self.assertGreaterEqual(server.MAX_AUTH_SIGNATURE_B64, 4412)


if __name__ == "__main__":
    unittest.main()
