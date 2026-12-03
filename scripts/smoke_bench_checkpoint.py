#!/usr/bin/env python3
"""Real-process smoke benchmark for the pre-merge integration checkpoint.

Spawns a local uvicorn relay with a temp SQLite DB, exercises PQ HTTP send/inbox,
group fan-out, and a small XFTP session path. Prints JSON lines to stdout.
Not a capacity study (COR-16/17); sample sizes are intentionally small.
"""
from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import database
import pq_auth
import pq_envelope
import pq_identity
import protocol


def _wait_http(url, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"relay did not become ready: {url}")


def _post(url, body):
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status, json.loads(resp.read().decode())


def _register(base, name, ident):
    bundle = pq_identity.sign_identity_bundle(name, ident)
    status, out = _post(
        f"{base}/register",
        {
            "username": name,
            "public_keys": bundle,
            "identity_sig": bundle["signature"],
        },
    )
    if status != 200:
        raise RuntimeError(out)
    return bundle


def main():
    port = int(os.environ.get("SEALED_SMOKE_PORT", "8765"))
    base = f"http://127.0.0.1:{port}"
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    xftp = tempfile.mkdtemp()
    env = os.environ.copy()
    env["SEALED_DB"] = db.name
    env["SEALED_XFTP_DIR"] = xftp
    env["SEALED_BIND"] = "127.0.0.1"
    env["SEALED_PORT"] = str(port)
    env.pop("SEALED_TESTING", None)

    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import server; server.run_relay()",
        ],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    results = {
        "commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "python": sys.version.split()[0],
        },
        "samples": {},
    }
    try:
        _wait_http(base + "/")
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        carol = pq_identity.generate_pq_identity()
        _register(base, "smokealice", alice)
        _register(base, "smokebob", bob)
        _register(base, "smokecarol", carol)
        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        ck = pq_identity.keys_for_envelope(carol)

        latencies = []
        for i in range(12):
            env_msg = pq_envelope.seal(
                f"smoke-{i}".encode(),
                sender="smokealice",
                recipient="smokebob",
                recipient_kem_public=bk["kem_public"],
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
            t0 = time.perf_counter()
            status, body = _post(
                f"{base}/send",
                {
                    "sender": "smokealice",
                    "recipient": "smokebob",
                    "payload": env_msg,
                },
            )
            dt = (time.perf_counter() - t0) * 1000
            if status != 200:
                raise RuntimeError(body)
            latencies.append(dt)
        results["samples"]["dm_submit_ack_ms"] = {
            "n": len(latencies),
            "mean": round(statistics.mean(latencies), 2),
            "p50": round(statistics.median(latencies), 2),
            "min": round(min(latencies), 2),
            "max": round(max(latencies), 2),
            "note": "HTTP /send durable accept; n=12 insufficient for p99",
        }

        # Multi-page inbox
        auth0 = pq_auth.auth_payload(
            "smokebob", bob["sig"]["secret_seed"], purpose="inbox", params={"after_id": 0}
        )
        # auth_payload may not accept params the same way — fall back
        try:
            status, page = _post(f"{base}/inbox", auth0)
        except Exception:
            auth0 = pq_auth.auth_payload("smokebob", bob["sig"]["secret_seed"], purpose="inbox")
            status, page = _post(f"{base}/inbox", auth0)
        results["samples"]["inbox_first_page"] = {
            "status": status,
            "count": len(page.get("messages") or []),
            "has_more": page.get("has_more"),
        }

        # Concurrent sends
        import concurrent.futures

        def one(i):
            env_msg = pq_envelope.seal(
                f"conc-{i}".encode(),
                sender="smokealice",
                recipient="smokecarol",
                recipient_kem_public=ck["kem_public"],
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
            t0 = time.perf_counter()
            st, _ = _post(
                f"{base}/send",
                {
                    "sender": "smokealice",
                    "recipient": "smokecarol",
                    "payload": env_msg,
                },
            )
            return st, (time.perf_counter() - t0) * 1000

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            conc = list(ex.map(one, range(8)))
        results["samples"]["concurrent_send"] = {
            "n": len(conc),
            "ok": sum(1 for s, _ in conc if s == 200),
            "mean_ms": round(statistics.mean(d for _, d in conc), 2),
        }

        # Representative group fan-out (3 pairwise seals + sends)
        t0 = time.perf_counter()
        packed = protocol.pack_group(
            protocol.new_group_id(),
            "smoke",
            ["smokealice", "smokebob", "smokecarol"],
            "fanout",
            event="message",
            membership_epoch=1,
        )
        for name, kem in (("smokebob", bk["kem_public"]), ("smokecarol", ck["kem_public"])):
            env_msg = pq_envelope.seal(
                packed.encode() if isinstance(packed, str) else packed,
                sender="smokealice",
                recipient=name,
                recipient_kem_public=kem,
                sender_sig_secret_seed=ak["sig_secret_seed"],
            )
            st, _ = _post(
                f"{base}/send",
                {"sender": "smokealice", "recipient": name, "payload": env_msg},
            )
            if st != 200:
                raise RuntimeError("group fan-out failed")
        results["samples"]["group_fanout_ms"] = {
            "members": 2,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

        # Tiny XFTP create + put round-trip timing
        chunk = protocol.XFTP_CHUNK_SIZES[0]
        auth = pq_auth.auth_payload(
            "smokealice",
            alice["sig"]["secret_seed"],
            purpose="xftp-create",
            params={"chunk_size": chunk, "n_chunks": 1},
        )
        # Compat if params binding differs
        if "chunk_size" not in auth:
            auth["chunk_size"] = chunk
            auth["n_chunks"] = 1
        t0 = time.perf_counter()
        try:
            st, xf = _post(f"{base}/xftp/create", auth)
            results["samples"]["xftp_create"] = {
                "status": st,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
                "file_id": xf.get("file_id"),
            }
        except urllib.error.HTTPError as e:
            results["samples"]["xftp_create"] = {
                "status": e.code,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": e.read().decode()[:200],
            }

        # Client persistence cost (keyfile save)
        import keyfile
        import pq_client

        tmp = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
        tmp.close()
        keys = pq_client.serialize_keys_for_keyfile(alice)
        times = []
        for _ in range(5):
            t0 = time.perf_counter()
            keyfile.save_keyfile(tmp.name, "smokealice", keys, "bench-pass", {"seen": []})
            times.append((time.perf_counter() - t0) * 1000)
        results["samples"]["keyfile_persist_ms"] = {
            "n": len(times),
            "mean": round(statistics.mean(times), 2),
            "min": round(min(times), 2),
            "max": round(max(times), 2),
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
