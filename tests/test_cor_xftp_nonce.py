"""XFTP suite versioning and transfer-state failure paths."""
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


class TestXftpTransferStateMachine(unittest.TestCase):
    def test_failed_put_does_not_drop_buffer_or_reseal(self):
        import client_gui
        from Crypto.Hash import SHA256

        m = client_gui.Messenger.__new__(client_gui.Messenger)
        chunk = protocol.XFTP_CHUNK_SIZES[0]
        key = os.urandom(32)
        m._xftp_tx = {
            "file_id": "aa" * 16,
            "put_secret": "bb" * 32,
            "key": key,
            "index": 0,
            "chunk_size": chunk,
            "size": chunk,
            "received": 0,
            "buf": bytearray(),
            "hasher": SHA256.new(),
            "pending_cipher": {},
        }
        plain = b"\x00" * chunk
        seal_calls = []
        real_seal = protocol.xftp_seal_chunk

        def counting_seal(*args, **kwargs):
            seal_calls.append(1)
            return real_seal(*args, **kwargs)

        class FailResp:
            status_code = 500
            text = "boom"
            headers = {}

        with mock.patch.object(protocol, "xftp_seal_chunk", side_effect=counting_seal):
            with mock.patch.object(client_gui, "requests") as req:
                req.put.return_value = FailResp()
                req.RequestException = Exception
                m._xftp_url = lambda fid, idx: f"http://example/{fid}/{idx}"
                # Push path retains plaintext until put succeeds.
                m._xftp_tx["hasher"].update(plain)
                m._xftp_tx["received"] += len(plain)
                m._xftp_tx["buf"].extend(plain)
                result = m.xftp_push(
                    m._xftp_tx["file_id"],
                    __import__("base64").b64encode(b"").decode(),  # no new data
                )
                # Empty push with full buffer should attempt put and fail.
                # Force put via internal path:
                with self.assertRaises(RuntimeError):
                    m._xftp_put_plain(plain)
                self.assertEqual(len(seal_calls), 1)
                # Retry must reseal zero times (reuse pending ciphertext).
                with self.assertRaises(RuntimeError):
                    m._xftp_put_plain(plain)
                self.assertEqual(len(seal_calls), 1)
                self.assertEqual(m._xftp_tx["index"], 0)

        # Successful retry of same ciphertext advances index once.
        class OkResp:
            status_code = 200
            text = ""
            headers = {}

        with mock.patch.object(protocol, "xftp_seal_chunk", side_effect=counting_seal):
            with mock.patch.object(client_gui, "requests") as req:
                req.put.return_value = OkResp()
                req.RequestException = Exception
                m._xftp_url = lambda fid, idx: f"http://example/{fid}/{idx}"
                m._xftp_put_plain(plain)
                self.assertEqual(m._xftp_tx["index"], 1)
                self.assertEqual(len(seal_calls), 1)


if __name__ == "__main__":
    unittest.main()
