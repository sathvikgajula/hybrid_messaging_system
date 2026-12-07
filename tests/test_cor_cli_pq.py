"""COR-07: networked CLI uses shared pq_client (no classical-only silent path)."""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import client_app
import database
import pq_client
import pq_identity
import protocol


class TestCorCliPq(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        os.environ.pop("SEALED_DEFAULT_SUITE", None)
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient
        import server

        cls.client = TestClient(server.app)
        cls.alice = pq_identity.generate_pq_identity()
        cls.bob = pq_identity.generate_pq_identity()
        for name, ident in (("clialice", cls.alice), ("clibobby", cls.bob)):
            body = pq_client.register_body(name, ident)
            r = cls.client.post("/register", json=body)
            assert r.status_code == 200, r.text

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.tmp.name)

    def test_default_suite_is_pq(self):
        self.assertEqual(pq_client.default_suite_id(), "sealed-pq-v1")

    def test_refused_peer_returns_to_menu_without_sending(self):
        with patch.object(client_app, "my_keys", self.alice), \
             patch("client_app.input", side_effect=["clibobby"]), \
             patch("client_app._lookup_peer", return_value={"ok": False, "error": "invalid identity"}), \
             patch("client_app.requests.post") as post:
            client_app.send_msg_flow()
            post.assert_not_called()

    def test_cli_helpers_roundtrip_via_shared_client(self):
        # Mimic CLI seal/open path without interactive prompts.
        payload, err = pq_client.seal_message(
            "cli hello",
            sender_keys=self.alice,
            recipient_pubs=pq_identity.sign_identity_bundle("clibobby", self.bob),
            sender="clialice",
            recipient="clibobby",
        )
        self.assertIsNone(err)
        self.assertEqual(payload.get("suite"), "sealed-pq-v1")
        send = self.client.post(
            "/send",
            json={"sender": "clialice", "recipient": "clibobby", "payload": payload},
        )
        self.assertEqual(send.status_code, 200, send.text)
        auth = pq_client.relay_auth_payload(
            "clibobby", self.bob, purpose="inbox"
        )
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200)
        msgs = inbox.json()["messages"]
        self.assertTrue(msgs)
        pt, ok, reason = pq_client.open_message(
            msgs[-1]["payload"],
            recipient_keys=self.bob,
            sender_pubs=pq_identity.sign_identity_bundle("clialice", self.alice),
            expected_recipient="clibobby",
        )
        self.assertTrue(ok, reason)
        self.assertEqual(pt, "cli hello")
        mid = msgs[-1]["id"]
        ack = pq_client.relay_auth_payload(
            "clibobby",
            self.bob,
            purpose="inbox-ack",
            params={"message_ids": [mid]},
        )
        self.assertEqual(self.client.post("/inbox/ack", json=ack).status_code, 200)

    def test_cli_module_no_longer_calls_generate_full_classical_by_default(self):
        # New-account path must not invoke educational multi-scheme keygen.
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SEALED_DEFAULT_SUITE", None)
            with patch("client_app.protocol.generate_user_keys") as gen:
                with patch("client_app.pq_identity.generate_pq_identity") as pqgen:
                    pqgen.return_value = self.alice
                    with patch("client_app.keyfile.prompt_passphrase", return_value="x" * 12):
                        with patch("client_app.keyfile.save_keyfile"):
                            with patch("client_app.requests.post") as post:
                                post.return_value.status_code = 200
                                with patch("client_app.input", side_effect=["cliuserx"]):
                                    with patch("client_app.os.path.exists", return_value=False):
                                        client_app.KEY_FILE = "unused.json"
                                        client_app.load_or_generate_keys()
                gen.assert_not_called()
                pqgen.assert_called_once()


if __name__ == "__main__":
    unittest.main()
