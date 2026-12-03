"""XFTP client nonce safety: retain ciphertext; suite versioning."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import protocol


class TestXftpSuiteVersion(unittest.TestCase):
    def test_offer_requires_supported_suite(self):
        base = {
            "name": "a.bin",
            "mime": "application/octet-stream",
            "size": protocol.XFTP_CHUNK_SIZES[0],
            "chunk_size": protocol.XFTP_CHUNK_SIZES[0],
            "n_chunks": 1,
            "sha256": "ab" * 32,
            "file_id": "cd" * 16,
            "get_secret": "ef" * 32,
            "key": "11" * 32,
            "expires": 9_999_999_999,
            "xftp_suite": "sealed-xftp-v0",
        }
        self.assertIsNone(protocol._xftp_offer_fields(base))
        base["xftp_suite"] = protocol.XFTP_SUITE_V2
        self.assertIsNotNone(protocol._xftp_offer_fields(base))

    def test_seal_open_roundtrip_v2(self):
        key = os.urandom(32)
        plain = b"\x02" * protocol.XFTP_CHUNK_SIZES[0]
        fid = "aa" * 16
        blob = protocol.xftp_seal_chunk(
            plain, key, 0, file_id=fid, suite=protocol.XFTP_SUITE_V2
        )
        out = protocol.xftp_open_chunk(
            blob, key, 0, file_id=fid, suite=protocol.XFTP_SUITE_V2
        )
        self.assertEqual(out, plain)

    def test_v1_aad_not_accepted_as_v2(self):
        key = os.urandom(32)
        plain = b"\x03" * protocol.XFTP_CHUNK_SIZES[0]
        fid = "bb" * 16
        # Craft v1-labeled AAD ciphertext.
        from Crypto.Cipher import AES
        from aes_utils import _GCM_TAG_LEN

        aad = protocol.xftp_chunk_aad(fid, 0, len(plain), suite=protocol.XFTP_SUITE_V1)
        cipher = AES.new(key, AES.MODE_GCM, nonce=protocol.xftp_nonce(key, 0))
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plain)
        blob = tag + ct
        with self.assertRaises(ValueError):
            protocol.xftp_open_chunk(
                blob, key, 0, file_id=fid, suite=protocol.XFTP_SUITE_V2
            )


class TestPendingCipherReuse(unittest.TestCase):
    def test_put_reuses_pending_blob(self):
        import client_gui

        m = client_gui.Messenger.__new__(client_gui.Messenger)
        m._xftp_tx = {
            "file_id": "aa" * 16,
            "put_secret": "bb" * 32,
            "key": os.urandom(32),
            "index": 0,
            "chunk_size": protocol.XFTP_CHUNK_SIZES[0],
        }
        plain = b"\x00" * protocol.XFTP_CHUNK_SIZES[0]
        calls = []

        def fake_put(url, headers=None, data=None, timeout=None):
            calls.append(bytes(data))

            class Resp:
                status_code = 200
                text = ""
                headers = {}

            return Resp()

        with mock.patch.object(client_gui, "requests") as req:
            req.put.side_effect = fake_put
            req.RequestException = Exception
            m._xftp_url = lambda fid, idx: f"http://example/{fid}/{idx}"
            # First encrypt+upload
            m._xftp_put_plain(plain)
            self.assertEqual(m._xftp_tx["index"], 1)
            # Simulate retry of same index by rolling back index and keeping pending.
            m._xftp_tx["index"] = 0
            # pending was cleared on success — re-seal for a forced retry path:
            from Crypto.Hash import SHA256

            m._xftp_tx["pending_cipher"] = {
                0: calls[0],
                "_plain_hash": {0: SHA256.new(plain).digest()},
            }
            m._xftp_put_plain(plain)
            self.assertEqual(calls[0], calls[1])


if __name__ == "__main__":
    unittest.main()
