"""COR-05: authenticated PQ→PQ identity rotation."""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import keyfile
import pq_client
import pq_identity
import pq_rotate
import protocol


def _seed_pq(username: str):
    keys = pq_identity.generate_pq_identity()
    body = pq_client.register_body(username, keys)
    ok = database.register_user_db(username, body["public_keys"], body["identity_sig"])
    if not ok:
        raise RuntimeError(f"seed failed for {username}")
    return keys, body


class TestRotateStateMachine(unittest.TestCase):
    def test_ensure_pending_reuses_keys(self):
        state = {}
        current = pq_identity.generate_pq_identity()
        persisted = []

        def persist():
            persisted.append(dict(state["pending_rotation"]))

        k1, fp1, p1 = pq_rotate.ensure_pending(
            username="rotreuse",
            current_keys=current,
            state=state,
            persist=persist,
            scope="both",
            expected_identity_version=1,
        )
        k2, fp2, p2 = pq_rotate.ensure_pending(
            username="rotreuse",
            current_keys=current,
            state=state,
            persist=persist,
            scope="both",
            expected_identity_version=1,
        )
        self.assertEqual(fp1, fp2)
        self.assertEqual(p1["op_id"], p2["op_id"])
        self.assertEqual(
            pq_client.serialize_keys_for_keyfile(k1),
            pq_client.serialize_keys_for_keyfile(k2),
        )
        self.assertEqual(len(persisted), 1)

    def test_ensure_pending_persist_failure_not_durable(self):
        state = {}
        current = pq_identity.generate_pq_identity()

        def boom():
            raise OSError("disk full")

        with self.assertRaises(pq_rotate.PersistFailed):
            pq_rotate.ensure_pending(
                username="rotfail",
                current_keys=current,
                state=state,
                persist=boom,
                scope="kem",
                expected_identity_version=1,
            )
        self.assertIsNone(pq_rotate.pending_from_state(state))

        # Retry after failure must mint fresh durable pending.
        saved = []

        def ok_persist():
            saved.append(1)

        k, fp, pending = pq_rotate.ensure_pending(
            username="rotfail",
            current_keys=current,
            state=state,
            persist=ok_persist,
            scope="kem",
            expected_identity_version=1,
        )
        self.assertEqual(len(saved), 1)
        self.assertEqual(pending["target_fingerprint"], fp)
        self.assertTrue(pq_client.is_pq_keys(k))

    def test_validate_pending_rejects_scope_and_account_mismatch(self):
        current = pq_identity.generate_pq_identity()
        state = {}
        _k, _fp, pending = pq_rotate.ensure_pending(
            username="rotval",
            current_keys=current,
            state=state,
            persist=lambda: None,
            scope="sig",
            expected_identity_version=2,
        )
        self.assertIsNotNone(
            pq_rotate.validate_pending_record(
                pending, username="otheruser", current_keys=current, scope="sig"
            )
        )
        self.assertIsNotNone(
            pq_rotate.validate_pending_record(
                pending, username="rotval", current_keys=current, scope="kem"
            )
        )
        other = pq_identity.generate_pq_identity()
        self.assertIsNotNone(
            pq_rotate.validate_pending_record(
                pending, username="rotval", current_keys=other, scope="sig"
            )
        )
        self.assertIsNone(
            pq_rotate.validate_pending_record(
                pending, username="rotval", current_keys=current, scope="sig"
            )
        )

    def test_mint_scopes(self):
        cur = pq_identity.generate_pq_identity()
        both = pq_rotate.mint_rotated_identity(cur, "both")
        self.assertNotEqual(both["key_id"], cur["key_id"])
        self.assertNotEqual(both["sig"]["public"], cur["sig"]["public"])
        self.assertNotEqual(both["kem"]["public"], cur["kem"]["public"])

        sig_only = pq_rotate.mint_rotated_identity(cur, "sig")
        self.assertEqual(sig_only["kem"]["public"], cur["kem"]["public"])
        self.assertNotEqual(sig_only["sig"]["public"], cur["sig"]["public"])

        kem_only = pq_rotate.mint_rotated_identity(cur, "kem")
        self.assertEqual(kem_only["sig"]["public"], cur["sig"]["public"])
        self.assertNotEqual(kem_only["kem"]["public"], cur["kem"]["public"])

    def test_enforce_rotation_scope(self):
        old = pq_identity.generate_pq_identity()
        old_bundle = pq_identity.sign_identity_bundle("scoper", old)
        both = pq_rotate.mint_rotated_identity(old, "both")
        both_bundle = pq_identity.sign_identity_bundle("scoper", both)
        pq_rotate.enforce_rotation_scope(old_bundle, both_bundle, "both")
        with self.assertRaises(ValueError):
            pq_rotate.enforce_rotation_scope(old_bundle, both_bundle, "sig")
        sig = pq_rotate.mint_rotated_identity(old, "sig")
        sig_bundle = pq_identity.sign_identity_bundle("scoper", sig)
        pq_rotate.enforce_rotation_scope(old_bundle, sig_bundle, "sig")
        with self.assertRaises(ValueError):
            pq_rotate.enforce_rotation_scope(old_bundle, sig_bundle, "kem")


class TestCor05PqRotation(unittest.TestCase):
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

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.tmp.name)

    def test_rotate_success_both(self):
        old, _ = _seed_pq("rotsucc")
        new = pq_rotate.mint_rotated_identity(old, "both")
        ver = database.get_identity_version("rotsucc")
        payload = pq_rotate.build_rotate_request(
            "rotsucc",
            old,
            new,
            scope="both",
            expected_identity_version=ver,
        )
        resp = self.client.post("/identity/rotate-pq", json=payload)
        self.assertEqual(resp.status_code, 200, resp.text)
        data = resp.json()
        self.assertEqual(data["suite"], "sealed-pq-v1")
        self.assertEqual(data["fingerprint"], pq_client.own_fingerprint(new))
        self.assertEqual(data["identity_version"], ver + 1)
        keys = self.client.get("/keys/rotsucc")
        self.assertEqual(keys.status_code, 200)
        self.assertEqual(keys.json()["fingerprint"], data["fingerprint"])
        self.assertEqual(keys.json()["identity_version"], ver + 1)

    def test_reject_unauthenticated_and_foreign(self):
        victim, _ = _seed_pq("rotvictm")
        attacker = pq_identity.generate_pq_identity()
        new = pq_rotate.mint_rotated_identity(victim, "both")
        body = pq_client.register_body("rotvictm", new)
        new_fp = pq_identity.public_fingerprint(body["public_keys"])
        ver = database.get_identity_version("rotvictm")
        auth = pq_rotate.authorize_rotation(
            "rotvictm",
            attacker,
            new_fingerprint=new_fp,
            scope="both",
            expected_identity_version=ver,
        )
        resp = self.client.post(
            "/identity/rotate-pq",
            json={
                "username": "rotvictm",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"],
                "old_key_id": victim["key_id"],
                "expected_identity_version": ver,
                "scope": "both",
                "rotation_signature": auth["rotation_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp.status_code, 401)

        resp2 = self.client.post(
            "/identity/rotate-pq",
            json={
                "username": "rotvictm",
                "timestamp": auth["timestamp"],
                "nonce": os.urandom(8).hex(),
                "old_key_id": victim["key_id"],
                "expected_identity_version": ver,
                "scope": "both",
                "rotation_signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp2.status_code, 401)

        reg = self.client.post(
            "/register",
            json={
                "username": "rotvictm",
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(reg.status_code, 400)
        self.assertIn("taken", reg.json()["detail"].lower())

    def test_reject_stale_version_and_conflicting_key_id(self):
        old, _ = _seed_pq("rotstale")
        new = pq_rotate.mint_rotated_identity(old, "sig")
        ver = database.get_identity_version("rotstale")
        payload = pq_rotate.build_rotate_request(
            "rotstale",
            old,
            new,
            scope="sig",
            expected_identity_version=ver + 5,
        )
        resp = self.client.post("/identity/rotate-pq", json=payload)
        self.assertEqual(resp.status_code, 409)
        self.assertIn("stale", resp.json()["detail"].lower())

        payload2 = pq_rotate.build_rotate_request(
            "rotstale",
            old,
            new,
            scope="sig",
            expected_identity_version=ver,
        )
        payload2["old_key_id"] = "deadbeefdeadbeef"
        resp2 = self.client.post("/identity/rotate-pq", json=payload2)
        self.assertEqual(resp2.status_code, 409)

    def test_reject_scope_component_mismatch(self):
        old, _ = _seed_pq("rotscope")
        # Claim kem scope but submit both-new keys.
        new = pq_rotate.mint_rotated_identity(old, "both")
        ver = database.get_identity_version("rotscope")
        payload = pq_rotate.build_rotate_request(
            "rotscope",
            old,
            new,
            scope="kem",
            expected_identity_version=ver,
        )
        resp = self.client.post("/identity/rotate-pq", json=payload)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("retain sig", resp.json()["detail"].lower())

        # Claim sig but change kem.
        payload2 = pq_rotate.build_rotate_request(
            "rotscope",
            old,
            new,
            scope="sig",
            expected_identity_version=ver,
        )
        resp2 = self.client.post("/identity/rotate-pq", json=payload2)
        self.assertEqual(resp2.status_code, 400)

    def test_rotation_version_requires_a_json_integer(self):
        old, _ = _seed_pq("rotint")
        version = database.get_identity_version("rotint")
        body = pq_rotate.build_rotate_request(
            "rotint", old, pq_rotate.mint_rotated_identity(old, "kem"),
            scope="kem", expected_identity_version=version,
        )
        for value in (str(version), True, float(version)):
            response = self.client.post("/identity/rotate-pq", json={
                **body, "expected_identity_version": value,
            })
            self.assertEqual(response.status_code, 422)
            self.assertEqual(database.get_identity_version("rotint"), version)

    def test_validation_errors_do_not_echo_submitted_data(self):
        response = self.client.post("/register", json={"invite": "test-only-marker"})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("test-only-marker", response.text)

    def test_strict_json_rejects_duplicate_fields(self):
        old, _ = _seed_pq("rotdupe")
        new = pq_rotate.mint_rotated_identity(old, "kem")
        ver = database.get_identity_version("rotdupe")
        payload = pq_rotate.build_rotate_request(
            "rotdupe", old, new, scope="kem", expected_identity_version=ver
        )
        raw = json.dumps(payload)
        # Inject duplicate top-level field.
        raw = raw[:-1] + ',"scope":"both"}'
        resp = self.client.post(
            "/identity/rotate-pq",
            content=raw.encode(),
            headers={"content-type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("duplicate", resp.text.lower())

    def test_reject_classical_account(self):
        from tests.conftest import seed_classical_account

        classical, _, _ = seed_classical_account("rotclass")
        new = pq_identity.generate_pq_identity()
        body = pq_client.register_body("rotclass", new)
        throwaway = pq_identity.generate_pq_identity()
        auth = pq_rotate.authorize_rotation(
            "rotclass",
            throwaway,
            new_fingerprint=pq_identity.public_fingerprint(body["public_keys"]),
            scope="both",
            expected_identity_version=1,
        )
        resp = self.client.post(
            "/identity/rotate-pq",
            json={
                "username": "rotclass",
                "timestamp": auth["timestamp"],
                "nonce": auth["nonce"],
                "old_key_id": throwaway["key_id"],
                "expected_identity_version": 1,
                "scope": "both",
                "rotation_signature": auth["rotation_signature"],
                "public_keys": body["public_keys"],
                "identity_sig": body["identity_sig"],
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("migrate", resp.json()["detail"].lower())
        self.assertTrue(isinstance(classical, dict) and "rsa" in classical)

    def test_response_loss_retry_reuses_pending(self):
        old, _ = _seed_pq("rotlossy")
        state = {}
        new, fp, pending = pq_rotate.ensure_pending(
            username="rotlossy",
            current_keys=old,
            state=state,
            persist=lambda: None,
            scope="kem",
            expected_identity_version=database.get_identity_version("rotlossy"),
        )
        ver = database.get_identity_version("rotlossy")
        payload = pq_rotate.build_rotate_request(
            "rotlossy",
            old,
            new,
            scope="kem",
            expected_identity_version=ver,
        )
        resp = self.client.post("/identity/rotate-pq", json=payload)
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["fingerprint"], fp)

        new2, fp2, pending2 = pq_rotate.ensure_pending(
            username="rotlossy",
            current_keys=old,
            state=state,
            persist=lambda: None,
            scope="kem",
            expected_identity_version=ver,
        )
        self.assertEqual(fp, fp2)
        self.assertEqual(pending["op_id"], pending2["op_id"])
        self.assertEqual(
            pq_client.serialize_keys_for_keyfile(new),
            pq_client.serialize_keys_for_keyfile(new2),
        )
        remote = self.client.get("/keys/rotlossy").json()
        self.assertEqual(remote["fingerprint"], fp)

        resp2 = self.client.post("/identity/rotate-pq", json=payload)
        self.assertIn(resp2.status_code, (401, 409))
        self.assertEqual(remote["fingerprint"], fp)
        self.assertTrue(protocol.fingerprint_equal(remote["fingerprint"], fp))

    def test_pending_restart_finalize_when_remote_matches(self):
        old, _ = _seed_pq("rotpend")
        state = {}
        new, fp, _ = pq_rotate.ensure_pending(
            username="rotpend",
            current_keys=old,
            state=state,
            persist=lambda: None,
            scope="both",
            expected_identity_version=1,
        )
        ver = database.get_identity_version("rotpend")
        payload = pq_rotate.build_rotate_request(
            "rotpend", old, new, scope="both", expected_identity_version=ver
        )
        self.assertEqual(
            self.client.post("/identity/rotate-pq", json=payload).status_code, 200
        )

        with mock.patch.object(
            pq_rotate,
            "fetch_remote_identity",
            return_value=(
                self.client.get("/keys/rotpend").json()["public_keys"],
                fp,
                ver + 1,
                None,
            ),
        ):
            ok, reason = pq_rotate.verify_remote_matches_pending(
                server_url="http://127.0.0.1:9",
                username="rotpend",
                expected_fp=fp,
            )
        self.assertTrue(ok, reason)
        self.assertIsNotNone(pq_rotate.pending_from_state(state))
        path = tempfile.NamedTemporaryFile(suffix=".key.json", delete=False).name
        try:
            pq_rotate.finalize_keyfile(
                path=path,
                username="rotpend",
                pq_keys=new,
                passphrase="test-passphrase-ok",
                state=state,
                prior_keys=old,
                scope="both",
            )
            _user, stored, _, new_state, _ = keyfile.load_keyfile(
                path, "test-passphrase-ok", require_encrypted=True
            )
            stored = pq_client.deserialize_keys_from_keyfile(stored)
            self.assertEqual(pq_client.own_fingerprint(stored), fp)
            self.assertIsNone(pq_rotate.pending_from_state(new_state))
            hist = new_state.get("historical_pq_open") or []
            self.assertTrue(hist, "prior KEM should be retained after both-scope rotate")
        finally:
            os.unlink(path)

    def test_finalize_empty_outbox(self):
        new = pq_identity.generate_pq_identity()
        state = {"pending_outbox": {}}
        path = tempfile.NamedTemporaryFile(suffix=".key.json", delete=False).name
        try:
            pq_rotate.finalize_keyfile(
                path=path,
                username="rotempty",
                pq_keys=new,
                passphrase="test-passphrase-ok",
                state=state,
            )
            _u, _k, _, new_state, _ = keyfile.load_keyfile(
                path, "test-passphrase-ok", require_encrypted=True
            )
            self.assertEqual(new_state.get("pending_outbox"), {})
        finally:
            os.unlink(path)

    def test_finalize_preserves_pending_outbox_cases(self):
        old = pq_identity.generate_pq_identity()
        new = pq_identity.generate_pq_identity()
        state = {
            "pending_outbox": {
                "dm:c:never": {
                    "recipient": "bob",
                    "status": "pending",
                    "payload": {"v": 1},
                },
                "dm:c:ambiguous": {
                    "recipient": "bob",
                    "status": "submitted",
                    "payload": {"v": 1},
                },
                "dm:c:accepted": {
                    "recipient": "bob",
                    "status": "accepted",
                    "payload": {"v": 1},
                    "local_finalized": False,
                },
            },
            "pending_group_ops": {
                "gop1": {"status": "partial", "pending": ["bob"], "done": []},
            },
            "pending_xftp_upload": {
                "file_id": "a" * 32,
                "publication": "uploading",
                "name": "x.bin",
            },
        }
        path = tempfile.NamedTemporaryFile(suffix=".key.json", delete=False).name
        try:
            pq_rotate.finalize_keyfile(
                path=path,
                username="rotbox",
                pq_keys=new,
                passphrase="test-passphrase-ok",
                state=state,
                prior_keys=old,
                scope="kem",
            )
            _u, _k, _, new_state, _ = keyfile.load_keyfile(
                path, "test-passphrase-ok", require_encrypted=True
            )
            box = new_state.get("pending_outbox") or {}
            self.assertIn("dm:c:never", box)
            self.assertIn("dm:c:ambiguous", box)
            self.assertIn("dm:c:accepted", box)
            self.assertEqual(box["dm:c:never"]["status"], "blocked_identity")
            self.assertEqual(box["dm:c:ambiguous"]["status"], "blocked_identity")
            self.assertEqual(box["dm:c:accepted"]["status"], "accepted")
            self.assertTrue(box["dm:c:accepted"].get("identity_rotated"))
            self.assertEqual(
                (new_state.get("pending_group_ops") or {})["gop1"]["status"],
                "blocked_identity",
            )
            xftp = new_state.get("pending_xftp_upload") or {}
            self.assertEqual(xftp.get("status"), "blocked_identity")
            self.assertTrue(xftp.get("identity_rotated"))
        finally:
            os.unlink(path)

    def test_historical_kem_open_after_recipient_rotation(self):
        recipient = pq_identity.generate_pq_identity()
        sender = pq_identity.generate_pq_identity()
        recip_pubs = pq_identity.sign_identity_bundle("histrecip", recipient)
        env, err = pq_client.seal_message(
            "queued before kem rotate",
            sender_keys=sender,
            recipient_pubs=recip_pubs,
            sender="histsend",
            recipient="histrecip",
        )
        self.assertIsNone(err)
        sender_pubs = pq_identity.sign_identity_bundle("histsend", sender)

        # Rotate recipient KEM; retain prior secret.
        new_recip = pq_rotate.mint_rotated_identity(recipient, "kem")
        state = {}
        pq_rotate.record_prior_kem_for_open(state, recipient, scope="kem")
        pt, ok, reason = pq_rotate.open_message_with_historical(
            env,
            recipient_keys=new_recip,
            sender_pubs=sender_pubs,
            expected_recipient="histrecip",
            state=state,
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, "queued before kem rotate")
        self.assertEqual(reason, "ok_historical_kem")

    def test_sender_sig_rotation_queued_message_unverifiable(self):
        """Envelope has no key_id; after sender SIG rotate, directory verify fails."""
        recipient = pq_identity.generate_pq_identity()
        sender = pq_identity.generate_pq_identity()
        recip_pubs = pq_identity.sign_identity_bundle("sigrecip", recipient)
        env, err = pq_client.seal_message(
            "signed under old key",
            sender_keys=sender,
            recipient_pubs=recip_pubs,
            sender="sigsendr",
            recipient="sigrecip",
        )
        self.assertIsNone(err)
        new_sender = pq_rotate.mint_rotated_identity(sender, "sig")
        new_pubs = pq_identity.sign_identity_bundle("sigsendr", new_sender)
        pt, ok, reason = pq_client.open_message(
            env,
            recipient_keys=recipient,
            sender_pubs=new_pubs,
            expected_recipient="sigrecip",
        )
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_account_switch_guard_on_persist(self):
        current = pq_identity.generate_pq_identity()
        state = {}
        session = {"gen": 1}

        def persist():
            if session["gen"] != 1:
                raise pq_rotate.PersistFailed("account switched during persist")
            raise OSError("simulated")

        with self.assertRaises(pq_rotate.PersistFailed):
            pq_rotate.ensure_pending(
                username="rotswitch",
                current_keys=current,
                state=state,
                persist=persist,
                scope="both",
                expected_identity_version=1,
            )
        self.assertIsNone(pq_rotate.pending_from_state(state))


class TestCor05ClientGuards(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = None
        import client_gui

        self.cg = client_gui
        self._old = client_gui.DATA_DIR
        client_gui.DATA_DIR = self.tmp

    def tearDown(self):
        if self._old is not None:
            self.cg.DATA_DIR = self._old

    def test_stale_session_blocks_finalize(self):
        m = self.cg.Messenger()
        m.username = "rotsess"
        m.keys = pq_identity.generate_pq_identity()
        m.passphrase = "test-passphrase-ok"
        m.state = {
            "pending_rotation": {
                "username": "rotsess",
                "target_fingerprint": "a" * 64,
                "pq_keys": pq_client.serialize_keys_for_keyfile(
                    pq_identity.generate_pq_identity()
                ),
                "scope": "both",
                "old_key_id": m.keys["key_id"],
                "old_fingerprint": pq_client.own_fingerprint(m.keys),
            }
        }
        m._session_gen = 3
        out = m._finalize_pending_rotation(session_gen=2, account="rotsess")
        self.assertFalse(out["ok"])
        self.assertEqual(out.get("code"), "stale_session")


if __name__ == "__main__":
    unittest.main()
