"""COR-05: confirm_key pins the reviewed bundle (no silent re-fetch swap)."""
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pq_identity
import protocol


class TestCorConfirmKey(unittest.TestCase):
    def test_confirm_uses_reviewed_bundle_not_refetch(self):
        import client_gui

        alice = pq_identity.generate_pq_identity()
        bob_old = pq_identity.generate_pq_identity()
        bob_new = pq_identity.generate_pq_identity()
        old_bundle = pq_identity.sign_identity_bundle("bobby", bob_old)
        new_bundle = pq_identity.sign_identity_bundle("bobby", bob_new)
        old_fp = protocol.fingerprint_public_keys(old_bundle) if hasattr(protocol, "fingerprint_public_keys") else None

        # Use pq_client fingerprints.
        import pq_client

        old_fp = pq_client.peer_fingerprint(old_bundle)
        new_fp = pq_client.peer_fingerprint(new_bundle)
        self.assertNotEqual(old_fp, new_fp)

        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m.username = "alice"
        m.keys = {
            "suite": "sealed-pq-v1",
            "sig": alice["sig"],
            "kem": alice["kem"],
        }
        m.state = {"tofu": {"bobby": "a" * 64}, "chats": {}}
        m.lock = __import__("threading").RLock()
        m._persist = MagicMock()
        m._emit = MagicMock()
        m._fp_display = lambda fp: protocol.format_fingerprint_display(fp)

        # First lookup returns changed key (old_bundle as "current" review set).
        lookup_payload = {
            "ok": False,
            "code": "tofu",
            "username": "bobby",
            "fingerprint": m._fp_display(old_fp),
            "fingerprint_full": old_fp,
            "previous": m._fp_display("a" * 64),
            "public_keys": old_bundle,
            "identity_sig": old_bundle["signature"],
            "error": "changed",
        }

        # If confirm re-fetched, it would see new_bundle — must not accept that path.
        with patch.object(m, "lookup", return_value=lookup_payload):
            with patch("client_gui.requests.get") as get:
                get.return_value.status_code = 200
                get.return_value.json.return_value = {
                    "public_keys": new_bundle,
                    "identity_sig": new_bundle["signature"],
                }
                ok = m.confirm_key("bobby")
                get.assert_not_called()
        self.assertTrue(ok.get("ok"), ok)
        self.assertEqual(m.state["tofu"]["bobby"], old_fp)

        # Explicit wrong fingerprint must fail.
        with patch.object(m, "lookup", return_value=lookup_payload):
            bad = m.confirm_key("bobby", fingerprint=new_fp)
        self.assertFalse(bad.get("ok"))


if __name__ == "__main__":
    unittest.main()
