"""COR-11: XFTP AAD binding, identical resume, path/filename hardening."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import protocol
import xftp


class TestCorXftp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = self.tmp

    def tearDown(self):
        for root, dirs, files in os.walk(self.tmp, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        os.rmdir(self.tmp)

    def test_aad_binds_file_id(self):
        key = os.urandom(32)
        plain = b"\x00" * protocol.XFTP_CHUNK_SIZES[0]
        fid_a = "aa" * 16
        fid_b = "bb" * 16
        blob = protocol.xftp_seal_chunk(plain, key, 0, file_id=fid_a)
        with self.assertRaises(ValueError):
            protocol.xftp_open_chunk(blob, key, 0, file_id=fid_b)

    def test_aad_binds_index(self):
        key = os.urandom(32)
        plain = b"\x01" * protocol.XFTP_CHUNK_SIZES[0]
        fid = "cc" * 16
        blob = protocol.xftp_seal_chunk(plain, key, 0, file_id=fid)
        with self.assertRaises(ValueError):
            protocol.xftp_open_chunk(blob, key, 1, file_id=fid)

    def test_resume_identical_ok_divergent_rejected(self):
        info = xftp.create(protocol.XFTP_CHUNK_SIZES[0], 1, owner="alice")
        key = os.urandom(32)
        plain = os.urandom(protocol.XFTP_CHUNK_SIZES[0])
        blob = protocol.xftp_seal_chunk(plain, key, 0, file_id=info["file_id"])
        first = xftp.put_chunk(info["file_id"], 0, info["put_secret"], blob)
        self.assertTrue(first["ok"])
        again = xftp.put_chunk(info["file_id"], 0, info["put_secret"], blob)
        self.assertTrue(again.get("resumed"))
        other = protocol.xftp_seal_chunk(
            os.urandom(protocol.XFTP_CHUNK_SIZES[0]),
            key,
            0,
            file_id=info["file_id"],
        )
        with self.assertRaises(ValueError):
            xftp.put_chunk(info["file_id"], 0, info["put_secret"], other)

    def test_filename_path_traversal_stripped(self):
        self.assertEqual(protocol.sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(protocol.sanitize_filename("a/b/c.txt"), "c.txt")


if __name__ == "__main__":
    unittest.main()
