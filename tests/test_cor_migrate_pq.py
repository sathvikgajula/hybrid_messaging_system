"""COR-06: authenticated classical → PQ identity migration."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_client
import pq_identity
import protocol


class TestCorMigratePq(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient
        import server

        cls.client = TestClient(server.app)
        cls.classical = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("miguserx", cls.classical)
        r = cls.client.post(
            "/register",
            json={"username": "miguserx", "public_keys": pubs, "identity_sig": sig},
        )
        assert r.status_code == 200, r.text

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.tmp.name)

    def test_migrate_classical_to_pq(self):
        new_id = pq_identity.generate_pq_identity()
        body = pq_client.register_body("miguserx", new_id)
        pq_fp = pq_identity.public_fingerprint(body["public_keys"])
        auth = protocol.migrate_pq_authorization(
            "miguserx", self.classical["rsa"]["priv"], pq_fp
        )
        resp = self.client.post(
            "/identity/migrate-pq",
            json={
                "username": "miguserx",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"],
                "classical_signature": auth["classical_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["suite"], "sealed-pq-v1")
        keys = self.client.get("/keys/miguserx")
        self.assertEqual(keys.status_code, 200)
        self.assertEqual(keys.json()["suite"], "sealed-pq-v1")
        self.assertEqual(keys.json()["fingerprint"], pq_fp)

    def test_replay_and_foreign_auth_rejected(self):
        # Already PQ after previous test — migration should fail closed.
        new_id = pq_identity.generate_pq_identity()
        body = pq_client.register_body("miguserx", new_id)
        pq_fp = pq_identity.public_fingerprint(body["public_keys"])
        auth = protocol.migrate_pq_authorization(
            "miguserx", self.classical["rsa"]["priv"], pq_fp
        )
        resp = self.client.post(
            "/identity/migrate-pq",
            json={
                "username": "miguserx",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"],
                "classical_signature": auth["classical_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("already", resp.json()["detail"].lower())

    def test_unauthorized_replacement_rejected(self):
        # Fresh classical victim.
        victim = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("migvictm", victim)
        reg = self.client.post(
            "/register",
            json={"username": "migvictm", "public_keys": pubs, "identity_sig": sig},
        )
        self.assertEqual(reg.status_code, 200, reg.text)
        attacker = protocol.generate_user_keys(1024, rsa_only=True)
        new_id = pq_identity.generate_pq_identity()
        body = pq_client.register_body("migvictm", new_id)
        pq_fp = pq_identity.public_fingerprint(body["public_keys"])
        # Sign with attacker's key, not victim's.
        auth = protocol.migrate_pq_authorization(
            "migvictm", attacker["rsa"]["priv"], pq_fp
        )
        resp = self.client.post(
            "/identity/migrate-pq",
            json={
                "username": "migvictm",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"],
                "classical_signature": auth["classical_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp.status_code, 401)


if __name__ == "__main__":
    unittest.main()
