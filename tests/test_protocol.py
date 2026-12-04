import sys
import os
import json
import base64
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import protocol
import keyfile
import database


class TestProtocol(unittest.TestCase):
    alice = None
    bob = None

    @classmethod
    def setUpClass(cls):
        cls.alice = protocol.generate_user_keys(1024, 512, 512)
        cls.bob = protocol.generate_user_keys(1024, 512, 512)
        cls.alice_pub = protocol.public_keys_from(cls.alice)
        cls.bob_pub = protocol.public_keys_from(cls.bob)

    def _roundtrip(self, scheme):
        payload = protocol.hybrid_encrypt(
            "hello bob", self.alice, self.bob_pub, scheme, "alice", "bob"
        )
        plaintext, ok, reason = protocol.hybrid_decrypt(
            payload, self.bob, self.alice['rsa']['pub'].encode(), expected_recipient="bob"
        )
        self.assertTrue(ok, reason)
        self.assertEqual(plaintext, "hello bob")

    def test_hybrid_rsa(self):
        self._roundtrip("rsa")

    def test_hybrid_elgamal(self):
        self._roundtrip("elgamal")

    def test_hybrid_rabin(self):
        self._roundtrip("rabin")

    def test_verify_before_decrypt_tampered_ciphertext(self):
        payload = protocol.hybrid_encrypt(
            "secret", self.alice, self.bob_pub, "rsa", "alice", "bob"
        )
        payload["ciphertext"] = "AAAA" + payload["ciphertext"][4:]
        plaintext, ok, reason = protocol.hybrid_decrypt(
            payload, self.bob, self.alice['rsa']['pub'].encode(), expected_recipient="bob"
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "bad signature")
        self.assertIsNone(plaintext)

    def test_wrong_recipient_is_rejected(self):
        payload = protocol.hybrid_encrypt(
            "secret", self.alice, self.bob_pub, "rsa", "alice", "bob"
        )
        payload["recipient"] = "mallory"
        plaintext, ok, reason = protocol.hybrid_decrypt(
            payload, self.bob, self.alice['rsa']['pub'].encode(), expected_recipient="bob"
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "wrong recipient")

    def test_identity_binds_username_to_key(self):
        pubs, sig = protocol.sign_identity_bundle("alice", self.alice)
        self.assertTrue(protocol.verify_identity_bundle("alice", pubs, sig))
        self.assertFalse(protocol.verify_identity_bundle("mallory", pubs, sig))

    def test_group_pack_stays_inside_ciphertext(self):
        gid = protocol.new_group_id()
        packed = protocol.pack_group(gid, "Weekend", ["alice", "bob"], "hi", event="invite")
        inner = protocol.parse_inner(packed)
        self.assertEqual(inner["kind"], "group")
        self.assertEqual(inner["members"], ["alice", "bob"])
        self.assertNotEqual(
            protocol.public_fingerprint(self.alice_pub),
            protocol.public_fingerprint(self.bob_pub),
        )
        self.assertEqual(len(protocol.public_fingerprint(self.alice_pub)), 64)

    def test_file_roundtrip_and_filename_sanitized(self):
        packed = protocol.pack_file("../../secret.txt", b"hello-bytes", "text/plain")
        inner = protocol.parse_inner(packed)
        self.assertEqual(inner["kind"], "file")
        self.assertEqual(inner["name"], "secret.txt")
        self.assertEqual(inner["data"], b"hello-bytes")
        payload = protocol.hybrid_encrypt(
            packed, self.alice, self.bob_pub, "rsa", "alice", "bob"
        )
        plaintext, ok, reason = protocol.hybrid_decrypt(
            payload, self.bob, self.alice["rsa"]["pub"].encode(), expected_recipient="bob"
        )
        self.assertTrue(ok, reason)
        again = protocol.parse_inner(plaintext)
        self.assertEqual(again["sha256"], inner["sha256"])
        self.assertEqual(again["data"], b"hello-bytes")

    def test_file_rejects_oversize_and_bad_hash(self):
        with patch.object(protocol, "MAX_FILE_BYTES", 16):
            with self.assertRaises(ValueError):
                protocol.pack_file("big.bin", b"x" * 17)
        packed = protocol.pack_file("ok.bin", b"abc")
        data = json.loads(packed)
        data["sha256"] = "0" * 64
        self.assertIsNone(protocol.parse_inner(json.dumps(data)))
        data = json.loads(packed)
        data["size"] = True
        self.assertIsNone(protocol.parse_inner(json.dumps(data)))

    def test_xftp_description_roundtrip_and_chunk_gcm(self):
        key = os.urandom(32)
        plain = b"hello-xftp" + os.urandom(200)
        padded = plain + b"\x00" * (protocol.XFTP_CHUNK_SIZES[0] - len(plain))
        file_id = "ab" * 16
        blob = protocol.xftp_seal_chunk(padded, key, 0, file_id=file_id)
        out = protocol.xftp_open_chunk(blob, key, 0, file_id=file_id)
        self.assertEqual(out[: len(plain)], plain)
        offer = {
            "name": "movie.bin",
            "mime": "application/octet-stream",
            "size": len(plain),
            "chunk_size": protocol.XFTP_CHUNK_SIZES[0],
            "n_chunks": 1,
            "sha256": "ab" * 32,
            "file_id": "ab" * 16,
            "get_secret": "cd" * 32,
            "key": key.hex(),
            "expires": int(time.time()) + 3600,
        }
        inner = protocol.parse_inner(protocol.pack_xftp(offer))
        self.assertEqual(inner["kind"], "xftp")
        self.assertEqual(inner["name"], "movie.bin")
        self.assertEqual(inner["size"], len(plain))
        with self.assertRaises(ValueError):
            protocol.pack_xftp({**offer, "size": protocol.MAX_XFTP_BYTES + 1})

    def test_call_signal_is_signed_inner_payload(self):
        call_id = protocol.new_call_id()
        sdp = (
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
            "a=fingerprint:sha-256 AA:BB:CC\r\n"
        )
        packed = protocol.pack_call("offer", call_id, sdp=sdp)
        inner = protocol.parse_inner(packed)
        self.assertEqual(inner["kind"], "call")
        self.assertEqual(inner["event"], "offer")
        self.assertEqual(inner["call_id"], call_id)
        with self.assertRaises(ValueError):
            protocol.pack_call("offer", "nope", sdp=sdp)
        with self.assertRaises(ValueError):
            protocol.pack_call("offer", call_id, sdp=sdp + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n")
        ice = protocol.pack_call(
            "ice",
            call_id,
            candidate={"candidate": "candidate:0 1 UDP 1 127.0.0.1 9 typ host", "sdpMid": "0", "sdpMLineIndex": 0},
        )
        self.assertEqual(protocol.parse_inner(ice)["event"], "ice")
        bad_ice = json.loads(ice)
        bad_ice["candidate"]["candidate"] = "<script>x</script>"
        self.assertIsNone(protocol.parse_inner(json.dumps(bad_ice)))

    def test_group_call_signals_need_group_id_and_stay_audio_only(self):
        call_id = protocol.new_call_id()
        gid = protocol.new_group_id()
        sdp = (
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
            "a=fingerprint:sha-256 AA:BB:CC\r\n"
        )
        ring = protocol.parse_inner(protocol.pack_call("ring", call_id, group_id=gid))
        self.assertEqual(ring["event"], "ring")
        self.assertEqual(ring["group_id"], gid)
        join = protocol.parse_inner(protocol.pack_call("join", call_id, group_id=gid))
        self.assertEqual(join["event"], "join")
        busy = protocol.parse_inner(protocol.pack_call("busy", call_id, group_id=gid))
        self.assertEqual(busy["event"], "busy")
        with self.assertRaises(ValueError):
            protocol.pack_call("ring", call_id)
        with self.assertRaises(ValueError):
            protocol.pack_call("join", call_id, sdp=sdp, group_id=gid)
        mesh_offer = protocol.pack_call("offer", call_id, sdp=sdp, group_id=gid)
        self.assertEqual(protocol.parse_inner(mesh_offer)["group_id"], gid)
        with self.assertRaises(ValueError):
            protocol.pack_call("offer", call_id, sdp=sdp + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n", group_id=gid)
        self.assertIsNone(protocol.parse_inner(json.dumps({
            "v": 1, "kind": "call", "event": "ring", "call_id": call_id,
        })))

    def test_admit_call_keeps_six_with_initiator_seat(self):
        self.assertEqual(protocol.MAX_CALL_PARTICIPANTS, 6)
        names = ["alice", "bob", "carol", "dave", "erin", "frank", "gina"]
        kept = protocol.admit_call_participants("alice", names)
        self.assertEqual(len(kept), 6)
        self.assertIn("alice", kept)
        self.assertNotIn("gina", kept)
        self.assertEqual(
            protocol.admit_call_participants("gina", names),
            ["gina", "alice", "bob", "carol", "dave", "erin"],
        )


class TestFingerprints(unittest.TestCase):
    def test_full_digest_and_legacy_upgrade(self):
        pubs = {"rsa": "BEGIN PUBLIC KEY alice-test"}
        full = protocol.public_fingerprint(pubs)
        self.assertEqual(len(full), 64)
        display = protocol.format_fingerprint_display(full)
        self.assertEqual(display.count(":"), 7)
        self.assertEqual(protocol.fingerprint_equal(full, full), True)
        self.assertEqual(protocol.fingerprint_equal(display, full), "upgrade")
        self.assertFalse(protocol.fingerprint_equal("00:11:22:33:44:55:66:77", full))


class TestRsaOaep(unittest.TestCase):
    def test_oaep_uses_sha256_not_sha1_default(self):
        from Crypto.Cipher import PKCS1_OAEP
        from Crypto.PublicKey import RSA
        from Crypto.Hash import SHA1
        from Crypto.Random import get_random_bytes
        from aes_utils import AES_KEY_LEN
        import rsa_utils

        priv, pub = rsa_utils.generate_rsa_keys(1024)
        aes_key = get_random_bytes(AES_KEY_LEN)
        wrapped = rsa_utils.rsa_encrypt(aes_key, pub)
        self.assertEqual(rsa_utils.rsa_decrypt(wrapped, priv), aes_key)
        # Ciphertexts produced with SHA-256 OAEP must not open under SHA-1 OAEP.
        key = RSA.import_key(priv)
        with self.assertRaises(ValueError):
            PKCS1_OAEP.new(key, hashAlgo=SHA1).decrypt(base64.b64decode(wrapped))


class TestKeyfile(unittest.TestCase):
    def test_encrypt_and_reload(self):
        keys = {"rsa": {"priv": "x", "pub": "y"}}
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            keyfile.save_keyfile(path, "alice", keys, "correct horse")
            with open(path) as f:
                blob = json.load(f)
            self.assertEqual(blob["kdf"], "pbkdf2-sha256")
            self.assertNotIn("keys", blob)
            user, loaded, encrypted, state, _session = keyfile.load_keyfile(
                path, "correct horse"
            )
            self.assertTrue(encrypted)
            self.assertEqual(user, "alice")
            self.assertEqual(loaded, keys)
            self.assertEqual(state, {})
        finally:
            os.unlink(path)

    def test_wrong_passphrase_fails(self):
        keys = {"rsa": {"priv": "x", "pub": "y"}}
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            keyfile.save_keyfile(path, "alice", keys, "right")
            with self.assertRaises(Exception):
                keyfile.load_keyfile(path, "wrong")
        finally:
            os.unlink(path)

    def test_atomic_replace_leaves_no_tmp(self):
        keys = {"rsa": {"priv": "x", "pub": "y"}}
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "alice.key.json")
            keyfile.save_keyfile(path, "alice", keys, "correct horse")
            keyfile.save_keyfile(path, "alice", keys, "correct horse")
            leftovers = [n for n in os.listdir(td) if n.endswith(".tmp") or n.startswith(".keyfile-")]
            self.assertEqual(leftovers, [])
            user, loaded, encrypted, _, _session = keyfile.load_keyfile(
                path, "correct horse"
            )
            self.assertEqual(user, "alice")
            self.assertTrue(encrypted)
            self.assertEqual(loaded, keys)

    def test_rejects_extreme_iterations_before_derive(self):
        keys = {"rsa": {"priv": "x", "pub": "y"}}
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            keyfile.save_keyfile(path, "alice", keys, "correct horse")
            with open(path) as f:
                blob = json.load(f)
            blob["iterations"] = keyfile.MAX_KDF_ITERATIONS + 1
            with open(path, "w") as f:
                json.dump(blob, f)
            with self.assertRaises(ValueError):
                keyfile.load_keyfile(path, "correct horse")
            blob["iterations"] = keyfile.MIN_KDF_ITERATIONS - 1
            with open(path, "w") as f:
                json.dump(blob, f)
            with self.assertRaises(ValueError):
                keyfile.load_keyfile(path, "correct horse")
        finally:
            os.unlink(path)


class TestServerAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp.close()
        cls.xftdir = tempfile.mkdtemp()
        os.environ["SEALED_XFTP_DIR"] = cls.xftdir
        # Educational classical relay mode for this legacy suite only (COR-08).
        os.environ["SEALED_ALLOW_CLASSICAL_REGISTER"] = "1"
        os.environ["SEALED_EDUCATIONAL_RELAY"] = "1"
        os.environ["SEALED_ALLOW_CLASSICAL_MESSAGING"] = "1"
        database.configure(cls.tmp.name)
        from fastapi.testclient import TestClient
        from server import app
        cls.client = TestClient(app)
        cls.alice = protocol.generate_user_keys(1024, 512, 512)
        cls.bob = protocol.generate_user_keys(1024, 512, 512)
        alice_pubs, alice_sig = protocol.sign_identity_bundle("alice", cls.alice)
        bob_pubs, bob_sig = protocol.sign_identity_bundle("bob", cls.bob)
        r1 = cls.client.post("/register", json={
            "username": "alice",
            "public_keys": alice_pubs,
            "identity_sig": alice_sig,
        })
        r2 = cls.client.post("/register", json={
            "username": "bob",
            "public_keys": bob_pubs,
            "identity_sig": bob_sig,
        })
        if r1.status_code != 200 or r2.status_code != 200:
            raise RuntimeError(r1.text + r2.text)

    @classmethod
    def tearDownClass(cls):
        os.environ.pop("SEALED_ALLOW_CLASSICAL_REGISTER", None)
        os.environ.pop("SEALED_ALLOW_CLASSICAL_MESSAGING", None)
        os.environ.pop("SEALED_EDUCATIONAL_RELAY", None)
        os.unlink(cls.tmp.name)
        for root, dirs, files in os.walk(cls.xftdir, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        os.rmdir(cls.xftdir)

    def test_inbox_rejects_missing_auth(self):
        resp = self.client.get("/inbox/alice")
        self.assertIn(resp.status_code, (404, 405))

    def test_inbox_rejects_bad_signature(self):
        auth = protocol.inbox_auth_payload("alice", self.alice['rsa']['priv'])
        # Structurally too short → request validation (422); long garbage → auth fail (401).
        auth["signature"] = "AAAA"
        resp = self.client.post("/inbox", json=auth)
        self.assertEqual(resp.status_code, 422)
        auth["signature"] = "A" * 64
        resp = self.client.post("/inbox", json=auth)
        self.assertEqual(resp.status_code, 401)

    def test_send_and_authenticated_inbox(self):
        payload = protocol.hybrid_encrypt(
            "hi from tests",
            self.alice,
            protocol.public_keys_from(self.bob),
            "rsa",
            "alice",
            "bob",
        )
        send = self.client.post("/send", json={
            "sender": "alice",
            "recipient": "bob",
            "payload": payload,
        })
        self.assertEqual(send.status_code, 200, send.text)
        auth = protocol.inbox_auth_payload("bob", self.bob['rsa']['priv'])
        inbox = self.client.post("/inbox", json=auth)
        self.assertEqual(inbox.status_code, 200)
        messages = inbox.json()["messages"]
        self.assertTrue(any(m["payload"]["sender"] == "alice" for m in messages))

    def test_register_rejects_swapped_identity(self):
        mallory = protocol.generate_user_keys(1024, 512, 512)
        pubs, sig = protocol.sign_identity_bundle("mallory", mallory)
        # Bind the signature to mallory, then try to publish it as eve
        resp = self.client.post("/register", json={
            "username": "eve",
            "public_keys": pubs,
            "identity_sig": sig,
        })
        self.assertEqual(resp.status_code, 400)

    def test_keys_endpoint_returns_verifiable_bundle(self):
        resp = self.client.get("/keys/alice")
        self.assertEqual(resp.status_code, 200)
        bundle = resp.json()
        self.assertTrue(protocol.verify_identity_bundle(
            "alice", bundle["public_keys"], bundle["identity_sig"]
        ))

    def test_register_does_not_require_invite(self):
        from unittest.mock import patch
        mallory = protocol.generate_user_keys(1024, 512, 512, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("zoe", mallory)
        with patch.dict(os.environ, {"SEALED_INVITE": "correct-horse-invite"}):
            ok = self.client.post("/register", json={
                "username": "zoe",
                "public_keys": pubs,
                "identity_sig": sig,
            })
        self.assertEqual(ok.status_code, 200, ok.text)

    def test_ice_requires_inbox_auth(self):
        resp = self.client.post("/ice", json={})
        self.assertIn(resp.status_code, (401, 422))
        auth = protocol.inbox_auth_payload("alice", self.alice["rsa"]["priv"], purpose="ice")
        from unittest.mock import patch
        with patch.dict(os.environ, {"SEALED_TURN_HOST": "sealed.example.com", "SEALED_TURN_SECRET": "s" * 24}):
            iced = self.client.post("/ice", json=auth)
        self.assertEqual(iced.status_code, 200, iced.text)
        urls = [s["urls"] for s in iced.json()["iceServers"]]
        self.assertTrue(any(u.startswith("stun:") for u in urls))
        self.assertTrue(any(u.startswith("turn:") for u in urls))

    def test_auth_signature_not_reusable_across_endpoints(self):
        inbox_auth = protocol.inbox_auth_payload("alice", self.alice["rsa"]["priv"], purpose="inbox")
        from unittest.mock import patch
        with patch.dict(os.environ, {"SEALED_TURN_HOST": "sealed.example.com", "SEALED_TURN_SECRET": "s" * 24}):
            iced = self.client.post("/ice", json=inbox_auth)
        self.assertEqual(iced.status_code, 401)
        xftp_auth = dict(inbox_auth)
        xftp_auth["chunk_size"] = protocol.XFTP_CHUNK_SIZES[0]
        xftp_auth["n_chunks"] = 1
        created = self.client.post("/xftp/create", json=xftp_auth)
        self.assertEqual(created.status_code, 401)

    def test_relay_rejects_educational_schemes(self):
        for scheme in protocol.EDUCATIONAL_SCHEMES:
            payload = protocol.hybrid_encrypt(
                "educational only",
                self.alice,
                protocol.public_keys_from(self.bob),
                scheme,
                "alice",
                "bob",
            )
            resp = self.client.post("/send", json={
                "sender": "alice",
                "recipient": "bob",
                "payload": payload,
            })
            self.assertEqual(resp.status_code, 400, scheme)
            self.assertIn("scheme", resp.json()["detail"])

    def test_xftp_chunk_put_get_and_rejects_bad_token(self):
        os.environ["SEALED_XFTP_DIR"] = self.xftdir
        chunk_size = protocol.XFTP_CHUNK_SIZES[0]
        auth = protocol.inbox_auth_payload(
            "alice",
            self.alice["rsa"]["priv"],
            purpose="xftp-create",
            params={"chunk_size": chunk_size, "n_chunks": 1},
        )
        created = self.client.post("/xftp/create", json=auth)
        self.assertEqual(created.status_code, 200, created.text)
        info = created.json()
        key = os.urandom(32)
        plain = os.urandom(1000)
        padded = plain + b"\x00" * (chunk_size - len(plain))
        blob = protocol.xftp_seal_chunk(padded, key, 0, file_id=info["file_id"])
        put = self.client.put(
            f"/xftp/{info['file_id']}/0",
            headers={"X-Sealed-Put": info["put_secret"]},
            content=blob,
        )
        self.assertEqual(put.status_code, 200, put.text)
        bad = self.client.get(
            f"/xftp/{info['file_id']}/0",
            headers={"X-Sealed-Get": "ab" * 32},
        )
        self.assertEqual(bad.status_code, 401)
        got = self.client.get(
            f"/xftp/{info['file_id']}/0",
            headers={"X-Sealed-Get": info["get_secret"]},
        )
        self.assertEqual(got.status_code, 200)
        opened = protocol.xftp_open_chunk(
            got.content, key, 0, file_id=info["file_id"]
        )
        self.assertEqual(opened[: len(plain)], plain)
        gone = self.client.delete(
            f"/xftp/{info['file_id']}",
            headers={"X-Sealed-Put": info["put_secret"]},
        )
        self.assertEqual(gone.status_code, 200)


class TestNetconfig(unittest.TestCase):
    def test_localhost_http_allowed(self):
        import netconfig
        netconfig.assert_safe_urls("http://127.0.0.1:8000", "ws://127.0.0.1:8000/ws")

    def test_public_http_rejected(self):
        import netconfig
        with self.assertRaises(ValueError):
            netconfig.assert_safe_urls("http://example.com", "ws://example.com/ws")

    def test_unfrozen_defaults_to_localhost(self):
        import netconfig
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            with patch.object(netconfig, "app_dir", return_value=d), \
                    patch.object(sys, "frozen", False, create=True), \
                    patch.dict(os.environ, {}, clear=True):
                http, ws = netconfig.load_relay_urls()
        self.assertEqual(http, "http://127.0.0.1:8000")
        self.assertEqual(ws, "ws://127.0.0.1:8000/ws")

    def test_frozen_uses_bundled_example(self):
        import netconfig
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "sealed.example.json"), "w", encoding="utf-8") as f:
                json.dump({"relay": "https://saled-max.duckdns.org"}, f)
            with patch.object(netconfig, "app_dir", return_value=d), \
                    patch.object(netconfig, "resource_dir", return_value=d), \
                    patch.object(sys, "frozen", True, create=True), \
                    patch.dict(os.environ, {}, clear=True):
                http, ws = netconfig.load_relay_urls()
        self.assertEqual(http, "https://saled-max.duckdns.org")
        self.assertEqual(ws, "wss://saled-max.duckdns.org/ws")

    def test_rsa_only_identity_roundtrip(self):
        keys = protocol.generate_user_keys(1024, rsa_only=True)
        pubs, sig = protocol.sign_identity_bundle("carol", keys)
        self.assertTrue(protocol.verify_identity_bundle("carol", pubs, sig))
        self.assertNotIn("elgamal", pubs)
        payload = protocol.hybrid_encrypt(
            "hi", keys, pubs, "rsa", "carol", "carol"
        )
        # encrypting to self is allowed by the crypto layer
        plaintext, ok, reason = protocol.hybrid_decrypt(
            payload, keys, pubs["rsa"].encode(), expected_recipient="carol"
        )
        self.assertTrue(ok, reason)
        self.assertEqual(plaintext, "hi")


class TestGroupRoster(unittest.TestCase):
    def setUp(self):
        import client_gui
        self.m = client_gui.Messenger()
        self.m.username = "alice"
        self.m.state = {"tofu": {}, "chats": {}, "seen": []}

    def _group(self, gid, members, creator="alice", epoch=1):
        cid = f"grp:{gid}"
        self.m.state["chats"][cid] = {
            "type": "group",
            "group_id": gid,
            "title": "G",
            "members": members,
            "membership_epoch": epoch,
            "creator": creator,
            "messages": [],
            "updated": 0,
        }
        return cid

    def test_non_creator_cannot_add_eavesdropper(self):
        gid = protocol.new_group_id()
        cid = self._group(gid, ["alice", "mallory"], creator="alice")
        inner = {
            "kind": "group",
            "event": "update",
            "group_id": gid,
            "title": "G",
            "members": ["alice", "mallory", "eve"],
            "membership_epoch": 2,
            "text": "",
        }
        self.m._ingest_group("mallory", inner, "rsa")
        self.assertEqual(self.m.state["chats"][cid]["members"], ["alice", "mallory"])

    def test_creator_can_update_members(self):
        gid = protocol.new_group_id()
        cid = self._group(gid, ["alice", "mallory"], creator="alice")
        inner = {
            "kind": "group",
            "event": "update",
            "group_id": gid,
            "title": "G",
            "members": ["alice", "mallory", "eve"],
            "membership_epoch": 2,
            "text": "",
        }
        self.m._ingest_group("alice", inner, "rsa")
        self.assertEqual(self.m.state["chats"][cid]["members"], ["alice", "mallory", "eve"])
        self.assertEqual(self.m.state["chats"][cid]["membership_epoch"], 2)

    def test_only_creator_can_invite_to_existing_group(self):
        gid = protocol.new_group_id()
        cid = self._group(gid, ["alice", "mallory"], creator="alice")
        self.m.active_chat = cid
        self.m.username = "mallory"
        denied = self.m.invite_to_group("eve")
        self.assertFalse(denied.get("ok"))
        self.m.username = "alice"

        def fake_lookup(username, trust_if_new=True):
            username = protocol.normalize_username(username)
            return {"ok": True, "username": username, "public_keys": {"rsa": "x"}, "fingerprint": "00"}

        self.m.lookup = fake_lookup
        sent = []

        def fake_send(to_user, plaintext, scheme=None, **kwargs):
            sent.append((to_user, plaintext, scheme))
            return {"ok": True}

        self.m._send_envelope = fake_send
        ok = self.m.invite_to_group("eve")
        self.assertTrue(ok.get("ok"), ok)
        self.assertIn("eve", self.m.state["chats"][cid]["members"])
        self.assertTrue(any(u == "eve" for u, _p, _s in sent))


class TestGroupCall(unittest.TestCase):
    def setUp(self):
        import client_gui
        self.m = client_gui.Messenger()
        self.m.username = "alice"
        self.m.state = {"tofu": {}, "chats": {}, "seen": []}
        self.sent = []

        def fake_lookup(username, trust_if_new=True):
            username = protocol.normalize_username(username)
            return {"ok": True, "username": username, "public_keys": {"rsa": "x"}, "fingerprint": "00"}

        def fake_send(to_user, plaintext, scheme=None, **kwargs):
            self.sent.append((to_user, json.loads(plaintext), scheme))
            return {"ok": True}

        self.m.lookup = fake_lookup
        self.m._send_envelope = fake_send

    def _group(self, members, creator="alice"):
        gid = protocol.new_group_id()
        cid = f"grp:{gid}"
        self.m.state["chats"][cid] = {
            "type": "group",
            "group_id": gid,
            "title": "Weekend",
            "members": list(members),
            "creator": creator,
            "messages": [],
            "updated": 0,
        }
        self.m.active_chat = cid
        return gid, cid

    def test_group_snapshot_allows_calls(self):
        self._group(["alice", "bob", "carol"])
        self.m.keys = protocol.generate_user_keys(1024, rsa_only=True)
        snap = self.m.snapshot()
        self.assertTrue(snap["active"]["can_call"])
        self.assertEqual(snap["max_call_participants"], 6)

    def test_start_group_call_rings_members_without_sdp(self):
        gid, _cid = self._group(["alice", "bob", "carol"])
        out = self.m.call_start("")
        self.assertTrue(out.get("ok"), out)
        self.assertEqual(out["mode"], "group")
        self.assertEqual(self.m.call["participants"], ["alice"])
        events = [body["event"] for _u, body, _s in self.sent]
        self.assertEqual(events, ["ring", "ring"])
        self.assertTrue(all(body["group_id"] == gid for _u, body, _s in self.sent))
        self.assertTrue(all("sdp" not in body for _u, body, _s in self.sent))

    def test_non_member_ring_is_ignored(self):
        gid, _cid = self._group(["alice", "bob"])
        inner = {"event": "ring", "call_id": protocol.new_call_id(), "group_id": gid}
        self.m._ingest_group_call("mallory", inner, 0)
        self.assertIsNone(self.m.call)

    def test_seventh_join_is_busy(self):
        gid, _cid = self._group(["alice", "bob", "carol", "dave", "erin", "frank", "gina"])
        call_id = protocol.new_call_id()
        self.m.call = {
            "id": call_id,
            "mode": "group",
            "group_id": gid,
            "title": "Weekend",
            "role": "caller",
            "status": "live",
            "initiator": "alice",
            "participants": ["alice", "bob", "carol", "dave", "erin", "frank"],
        }
        self.m._ingest_group_call("gina", {"event": "join", "call_id": call_id, "group_id": gid}, 0)
        self.assertNotIn("gina", self.m.call["participants"])
        self.assertEqual(len(self.m.call["participants"]), 6)
        self.assertTrue(any(u == "gina" and body["event"] == "busy" for u, body, _s in self.sent))

    def test_join_when_already_full_is_refused(self):
        gid, _cid = self._group(["alice", "bob", "carol", "dave", "erin", "frank", "gina"])
        call_id = protocol.new_call_id()
        self.m.username = "gina"
        self.m.call = {
            "id": call_id,
            "mode": "group",
            "group_id": gid,
            "title": "Weekend",
            "role": "callee",
            "status": "ringing",
            "initiator": "alice",
            "participants": ["alice", "bob", "carol", "dave", "erin", "frank"],
        }
        denied = self.m.call_join()
        self.assertFalse(denied.get("ok"))
        self.assertIn("full", denied.get("error", "").lower())

    def test_join_returns_existing_peers_to_mesh(self):
        gid, _cid = self._group(["alice", "bob", "carol"])
        call_id = protocol.new_call_id()
        self.m.username = "carol"
        self.m.call = {
            "id": call_id,
            "mode": "group",
            "group_id": gid,
            "title": "Weekend",
            "role": "callee",
            "status": "ringing",
            "initiator": "alice",
            "participants": ["alice", "bob"],
        }
        out = self.m.call_join()
        self.assertTrue(out.get("ok"), out)
        self.assertEqual(set(out.get("peers") or []), {"alice", "bob"})
        self.assertEqual(self.m.call["participants"], ["carol"])
        self.assertTrue(any(body["event"] == "join" for _u, body, _s in self.sent))

    def test_glare_keeps_lower_call_id(self):
        gid, _cid = self._group(["alice", "bob"])
        high = "f" * 32
        low = "0" * 32
        self.m.call = {
            "id": high,
            "mode": "group",
            "group_id": gid,
            "title": "Weekend",
            "role": "caller",
            "status": "calling",
            "initiator": "alice",
            "participants": ["alice"],
        }
        self.m._ingest_group_call("bob", {"event": "ring", "call_id": low, "group_id": gid}, 0)
        self.assertEqual(self.m.call["id"], low)
        self.assertEqual(self.m.call["status"], "ringing")
        self.assertEqual(self.m.call["initiator"], "bob")
        events = self.m.poll()
        self.assertTrue(any(e.get("event") == "ring" and e.get("auto_join") for e in events))
        self.assertTrue(any(body.get("event") == "hangup" and body.get("call_id") == high for _u, body, _s in self.sent))

    def test_group_reject_does_not_end_initiator(self):
        gid, _cid = self._group(["alice", "bob", "carol"])
        call_id = protocol.new_call_id()
        self.m.call = {
            "id": call_id,
            "mode": "group",
            "group_id": gid,
            "title": "Weekend",
            "role": "caller",
            "status": "calling",
            "initiator": "alice",
            "participants": ["alice"],
        }
        self.m._ingest_group_call("bob", {"event": "reject", "call_id": call_id, "group_id": gid}, 0)
        self.assertIsNotNone(self.m.call)
        self.assertEqual(self.m.call["status"], "calling")

    def test_direct_call_still_needs_sdp(self):
        cid = "dm:bob"
        self.m.state["chats"][cid] = {
            "type": "dm",
            "title": "bob",
            "members": ["alice", "bob"],
            "messages": [],
            "updated": 0,
        }
        self.m.active_chat = cid
        denied = self.m.call_start("")
        self.assertFalse(denied.get("ok"))
        sdp = (
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
            "a=fingerprint:sha-256 AA:BB:CC\r\n"
        )
        ok = self.m.call_start(sdp)
        self.assertTrue(ok.get("ok"), ok)
        self.assertEqual(ok["mode"], "dm")
        self.assertEqual(self.sent[0][1]["event"], "offer")


class TestClientIp(unittest.TestCase):
    def test_trust_proxy_uses_last_hop(self):
        from unittest.mock import MagicMock, patch
        import server
        req = MagicMock()
        req.headers.get.side_effect = lambda k, d="": {
            "x-forwarded-for": "1.1.1.1, 9.9.9.9",
            "x-real-ip": "",
        }.get(k, d)
        req.client.host = "127.0.0.1"
        with patch.dict(os.environ, {"SEALED_TRUST_PROXY": "1"}):
            self.assertEqual(server._client_ip(req), "9.9.9.9")

    def test_without_proxy_uses_socket_peer(self):
        from unittest.mock import MagicMock, patch
        import server
        req = MagicMock()
        req.headers.get.return_value = "1.1.1.1"
        req.client.host = "10.0.0.8"
        with patch.dict(os.environ, {"SEALED_TRUST_PROXY": "0"}):
            self.assertEqual(server._client_ip(req), "10.0.0.8")


if __name__ == '__main__':
    unittest.main()
