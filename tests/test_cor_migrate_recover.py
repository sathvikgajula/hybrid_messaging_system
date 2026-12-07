"""Behavioral COR-06 migration recovery: reuse pending keys; verify remote fp."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import pq_client
import pq_identity
import pq_migrate
import protocol


class TestMigrateStateMachine(unittest.TestCase):
    def test_failed_save_cannot_be_reused_as_durable(self):
        state = {}
        args = dict(username="migsave", classical_keys={}, state=state)
        with self.assertRaises(OSError):
            pq_migrate.ensure_pending(**args, persist=mock.Mock(side_effect=OSError("disk full")))
        self.assertNotIn("pending_migration", state)
        persist = mock.Mock()
        _, fp, pending = pq_migrate.ensure_pending(**args, persist=persist)
        persist.assert_called_once()
        del pending["target_fingerprint"]  # Compatible with an older recovery record.
        self.assertEqual(pq_migrate.ensure_pending(**args, persist=persist)[1], fp)
        self.assertEqual(pending["target_fingerprint"], fp)
        pending["username"] = "different"
        with self.assertRaises(ValueError):
            pq_migrate.ensure_pending(**args, persist=persist)

    def test_ensure_pending_reuses_keys(self):
        state = {}
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        persisted = []

        def persist():
            persisted.append(dict(state["pending_migration"]))

        k1, fp1, p1 = pq_migrate.ensure_pending(
            username="migreuse",
            classical_keys=classical,
            state=state,
            persist=persist,
        )
        k2, fp2, p2 = pq_migrate.ensure_pending(
            username="migreuse",
            classical_keys=classical,
            state=state,
            persist=persist,
        )
        self.assertEqual(fp1, fp2)
        self.assertEqual(p1["op_id"], p2["op_id"])
        self.assertEqual(
            pq_client.serialize_keys_for_keyfile(k1),
            pq_client.serialize_keys_for_keyfile(k2),
        )
        self.assertEqual(len(persisted), 1)

    def test_already_pq_wrong_fingerprint_refuses(self):
        expected = "ab" * 32
        with mock.patch.object(
            pq_migrate,
            "fetch_remote_identity",
            return_value=(None, "cd" * 32, None),
        ):
            ok, reason = pq_migrate.verify_remote_matches_pending(
                server_url="http://127.0.0.1:9",
                username="x",
                expected_fp=expected,
                response_fp=None,
            )
        self.assertFalse(ok)
        self.assertIn("does not match", reason)

    def test_response_omitted_fingerprint_still_checks_remote(self):
        expected = "11" * 32
        with mock.patch.object(
            pq_migrate,
            "fetch_remote_identity",
            return_value=({"suite": "sealed-pq-v1"}, expected, None),
        ):
            ok, reason = pq_migrate.verify_remote_matches_pending(
                server_url="http://127.0.0.1:9",
                username="x",
                expected_fp=expected,
                response_fp=None,
            )
        self.assertTrue(ok)


class TestMigrateHttpIntegration(unittest.TestCase):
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

        cls.classical, pubs, sig = seed_classical_account("migrecov")

    def test_lost_response_retry_reuses_pending(self):
        state = {}
        keys, fp, _ = pq_migrate.ensure_pending(
            username="migrecov",
            classical_keys=self.classical,
            state=state,
            persist=lambda: None,
        )
        body = pq_client.register_body("migrecov", keys)
        auth = protocol.migrate_pq_authorization(
            "migrecov", self.classical["rsa"]["priv"], fp
        )
        resp = self.client.post(
            "/identity/migrate-pq",
            json={
                "username": "migrecov",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"],
                "classical_signature": auth["classical_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["fingerprint"], fp)
        # Retry must not generate new keys — same pending fingerprint verifies.
        keys2, fp2, _ = pq_migrate.ensure_pending(
            username="migrecov",
            classical_keys=self.classical,
            state=state,
            persist=lambda: None,
        )
        self.assertEqual(fp, fp2)
        remote = self.client.get("/keys/migrecov").json()["fingerprint"]
        self.assertEqual(remote, fp)
        # Second migrate attempt with same pending keys sees already-PQ.
        resp2 = self.client.post(
            "/identity/migrate-pq",
            json={
                "username": "migrecov",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"] + "ff",
                "classical_signature": auth["classical_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp2.status_code, 400)
        self.assertIn("already", resp2.json()["detail"].lower())


if __name__ == "__main__":
    unittest.main()
