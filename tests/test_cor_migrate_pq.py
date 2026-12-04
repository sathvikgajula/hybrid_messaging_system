"""COR-06: authenticated classical → PQ identity migration."""
import json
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
        from tests.conftest import seed_classical_account

        cls.classical, pubs, sig = seed_classical_account("miguserx")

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
        from tests.conftest import seed_classical_account

        victim, pubs, sig = seed_classical_account("migvictm")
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

    def test_migrate_rejects_duplicate_json_fields(self):
        from tests.conftest import seed_classical_account

        classical, _pubs, _sig = seed_classical_account("migdupxx")
        new_id = pq_identity.generate_pq_identity()
        body = pq_client.register_body("migdupxx", new_id)
        pq_fp = pq_identity.public_fingerprint(body["public_keys"])
        auth = protocol.migrate_pq_authorization(
            "migdupxx", classical["rsa"]["priv"], pq_fp
        )
        raw = (
            b'{"username":"migdupxx","username":"eviluser","timestamp":'
            + str(auth["timestamp"]).encode()
            + b',"nonce":"'
            + auth["nonce"].encode()
            + b'","classical_signature":"'
            + auth["classical_signature"].encode()
            + b'","public_keys":'
            + json.dumps(body["public_keys"]).encode()
            + b',"identity_sig":"'
            + body["identity_sig"].encode()
            + b'"}'
        )
        resp = self.client.post(
            "/identity/migrate-pq",
            content=raw,
            headers={"content-type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("duplicate", resp.json()["detail"].lower())


if __name__ == "__main__":
    unittest.main()
