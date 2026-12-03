"""COR-08: operational PQ-only cutover — no silent classical signup/fallback."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_client
import pq_identity
import protocol
import server


class TestCor08DefaultSuite(unittest.TestCase):
    def tearDown(self):
        os.environ.pop(pq_client.DEFAULT_SUITE_ENV, None)
        os.environ.pop(pq_client.ALLOW_CLASSICAL_SIGNUP_ENV, None)

    def test_default_is_pq_even_with_legacy_env(self):
        os.environ.pop(pq_client.ALLOW_CLASSICAL_SIGNUP_ENV, None)
        os.environ[pq_client.DEFAULT_SUITE_ENV] = "rsa"
        self.assertEqual(pq_client.default_suite_id(), pq_client.SUITE_PQ)

    def test_classical_requires_explicit_allow(self):
        os.environ[pq_client.ALLOW_CLASSICAL_SIGNUP_ENV] = "1"
        os.environ[pq_client.DEFAULT_SUITE_ENV] = "rsa"
        self.assertEqual(pq_client.default_suite_id(), "rsa")

    def test_require_pq_operational_keys(self):
        pq = pq_identity.generate_pq_identity()
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        self.assertIsNone(pq_client.require_pq_operational_keys(pq))
        self.assertIsNotNone(pq_client.require_pq_operational_keys(classical))


class TestCor08RegisterGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        # Keep classical register allowed for class fixtures; individual tests
        # that assert the cutover clear the env temporarily.
        os.environ["SEALED_ALLOW_CLASSICAL_REGISTER"] = "1"
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient

        cls.client = TestClient(server.app)

    def tearDown(self):
        os.environ["SEALED_ALLOW_CLASSICAL_REGISTER"] = "1"
        server.reset_rate_limits()

    def test_classical_register_rejected_by_default(self):
        prev = os.environ.pop("SEALED_ALLOW_CLASSICAL_REGISTER", None)
        try:
            classical = protocol.generate_user_keys(1024, rsa_only=True)
            pubs, sig = protocol.sign_identity_bundle("classreg", classical)
            resp = self.client.post(
                "/register",
                json={
                    "username": "classreg",
                    "public_keys": pubs,
                    "identity_sig": sig,
                },
            )
            self.assertEqual(resp.status_code, 400)
            self.assertIn(
                "Classical RSA registration disabled", resp.json()["detail"]
            )
        finally:
            if prev is None:
                os.environ["SEALED_ALLOW_CLASSICAL_REGISTER"] = "1"
            else:
                os.environ["SEALED_ALLOW_CLASSICAL_REGISTER"] = prev

    def test_pq_register_still_works(self):
        ident = pq_identity.generate_pq_identity()
        body = pq_client.register_body("pqregok", ident)
        resp = self.client.post("/register", json=body)
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_classical_register_with_explicit_allow(self):
        os.environ["SEALED_ALLOW_CLASSICAL_REGISTER"] = "1"
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("edureg", classical)
        resp = self.client.post(
            "/register",
            json={"username": "edureg", "public_keys": pubs, "identity_sig": sig},
        )
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json().get("suite"), "classical-rsa")


if __name__ == "__main__":
    unittest.main()
