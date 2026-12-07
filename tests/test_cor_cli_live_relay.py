"""COR-06/07: real uvicorn relay + CLI process (not TestClient / shared-helper only)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import keyfile
import pq_client
import pq_identity
import protocol


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _wait_http(url: str, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001 — readiness poll
            last = exc
            time.sleep(0.1)
    raise RuntimeError(f"relay not ready at {url}: {last}")


def _http_json(method: str, url: str, body=None, timeout: float = 30.0):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode()
        return resp.status, json.loads(raw) if raw else {}


class TestCorCliLiveRelay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _free_port()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.db.close()
        cls.xftp = tempfile.mkdtemp()
        cls.workdir = tempfile.mkdtemp()
        env = os.environ.copy()
        env["SEALED_DB"] = cls.db.name
        env["SEALED_XFTP_DIR"] = cls.xftp
        env["SEALED_BIND"] = "127.0.0.1"
        env["SEALED_PORT"] = str(cls.port)
        env["SEALED_ALLOW_CLASSICAL_REGISTER"] = "1"
        env.pop("SEALED_TESTING", None)
        cls.relay = subprocess.Popen(
            [sys.executable, "-c", "import server; server.run_relay()"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            _wait_http(cls.base + "/")
        except Exception:
            err = cls.relay.stderr.read().decode() if cls.relay.stderr else ""
            cls.relay.kill()
            raise RuntimeError(f"uvicorn failed:\n{err}") from None

    @classmethod
    def tearDownClass(cls):
        cls.relay.terminate()
        try:
            cls.relay.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.relay.kill()
        try:
            os.unlink(cls.db.name)
        except OSError:
            pass

    def _cli_env(self) -> dict:
        env = os.environ.copy()
        env["SEALED_RELAY"] = self.base
        env["SEALED_WS"] = f"ws://127.0.0.1:{self.port}/ws"
        env["HYBRID_PASSPHRASE"] = "live-cli-test-passphrase"
        env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
        return env

    def _run_cli(self, keyfile_path: str, stdin_text: str, timeout: float = 90.0):
        env = self._cli_env()
        proc = subprocess.run(
            [sys.executable, "client_app.py", keyfile_path],
            cwd=ROOT,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc

    def test_cli_process_pq_register_send_inbox(self):
        alice_kf = os.path.join(self.workdir, "alice_live.json")
        bob_kf = os.path.join(self.workdir, "bob_live.json")

        # Menu: 1 send, 2 inbox, 3 migrate, 4 rotate, 5 exit
        alice_reg = self._run_cli(alice_kf, "alicecli\n5\n")
        self.assertEqual(alice_reg.returncode, 0, alice_reg.stderr + alice_reg.stdout)
        self.assertIn("Registered on server successfully", alice_reg.stdout)
        self.assertTrue(os.path.isfile(alice_kf))

        bob_reg = self._run_cli(bob_kf, "bobbycli\n5\n")
        self.assertEqual(bob_reg.returncode, 0, bob_reg.stderr + bob_reg.stdout)
        self.assertIn("Registered on server successfully", bob_reg.stdout)

        send = self._run_cli(alice_kf, "1\nbobbycli\nlive pq hello\n5\n")
        self.assertEqual(send.returncode, 0, send.stderr + send.stdout)
        self.assertIn("Message sent", send.stdout)

        inbox = self._run_cli(bob_kf, "2\n5\n")
        self.assertEqual(inbox.returncode, 0, inbox.stderr + inbox.stdout)
        self.assertIn("live pq hello", inbox.stdout)
        self.assertIn("sealed-pq-v1", inbox.stdout)

    def test_cli_process_classical_migrate_to_pq(self):
        # Seed classical account via HTTP (educational register allow on this relay).
        classical = protocol.generate_user_keys(1024, rsa_only=True)
        username = "miglivex"
        pubs, sig = protocol.sign_identity_bundle(username, classical)
        status, body = _http_json(
            "POST",
            f"{self.base}/register",
            {
                "username": username,
                "public_keys": pubs,
                "identity_sig": sig,
            },
        )
        self.assertEqual(status, 200, body)

        kf = os.path.join(self.workdir, "mig_live.json")
        keyfile.save_keyfile(
            kf,
            username,
            classical,
            "live-cli-test-passphrase",
            {"contacts": {}, "seen": [], "rejected": []},
        )

        mig = self._run_cli(kf, "3\nMIGRATE\n5\n", timeout=120.0)
        self.assertEqual(mig.returncode, 0, mig.stderr + mig.stdout)
        self.assertIn("Migrated", mig.stdout)

        status, remote = _http_json("GET", f"{self.base}/keys/{username}")
        self.assertEqual(status, 200, remote)
        self.assertEqual(remote.get("suite"), "sealed-pq-v1")

        # Reloaded keyfile must be PQ and usable for a trivial seal via shared client.
        _ident, loaded, _enc, _state, _session = keyfile.load_keyfile(
            kf, "live-cli-test-passphrase"
        )
        loaded = pq_client.deserialize_keys_from_keyfile(loaded)
        self.assertTrue(pq_client.is_pq_keys(loaded))


if __name__ == "__main__":
    unittest.main()
