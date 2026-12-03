#!/usr/bin/env python3
"""Real-process smoke benchmark for the pre-merge integration checkpoint.

Spawns a local uvicorn relay with a temp SQLite DB, exercises PQ HTTP send/inbox,
group fan-out, and a small XFTP create+put+get path. Prints JSON to stdout.

Not a capacity study (COR-16/17). Sample sizes are intentionally small — do not
invent p99 values from these runs.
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


def _put(url, data: bytes, headers: dict):
    req = urllib.request.Request(url, data=data, headers=headers, method="PUT")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status, resp.read()


def _get(url, headers: dict):
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status, resp.read()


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
        [sys.executable, "-c", "import server; server.run_relay()"],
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
        "metric_notes": {
            "dm_relay_accept_ms": "HTTP /send durable relay acceptance only — not recipient decrypt/delivery",
            "group_fanout_ms": "Two recipient pairwise submissions (not full membership protocol)",
            "xftp_create_ms": "Transfer slot creation only — not end-to-end file throughput",
            "xftp_small_transfer_ms": "One-chunk put+get of minimum chunk size",
            "inbox_first_page": "Single page retrieval; not multi-page unless has_more",
            "keyfile_persist_cold_ms": "Includes cold PBKDF2 derivation (200k iterations)",
            "keyfile_persist_warm_ms": "Cached storage-key session — no PBKDF2",
        },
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
        results["samples"]["dm_relay_accept_ms"] = {
            "n": len(latencies),
            "mean": round(statistics.mean(latencies), 2),
            "p50": round(statistics.median(latencies), 2),
            "min": round(min(latencies), 2),
            "max": round(max(latencies), 2),
            "measures": "relay durable accept via HTTP /send",
            "note": "n=12 insufficient for p99; not recipient delivery latency",
        }

        # First-page inbox retrieval (pair rate-limit prevents filling 50 msgs
        # quickly for a second page in this smoke; multi-page is unit-tested).
        t0 = time.perf_counter()
        auth = pq_auth.auth_payload(
            "smokebob",
            bob["sig"]["secret_seed"],
            purpose="inbox",
            params={"after_id": 0},
        )
        status, page = _post(f"{base}/inbox", auth)
        results["samples"]["inbox_first_page"] = {
            "status": status,
            "count": len(page.get("messages") or []),
            "has_more": page.get("has_more"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "measures": "single authenticated inbox page — not a multi-page drain",
        }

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
        results["samples"]["concurrent_relay_accept"] = {
            "n": len(conc),
            "ok": sum(1 for s, _ in conc if s == 200),
            "mean_ms": round(statistics.mean(d for _, d in conc), 2),
            "measures": "concurrent HTTP /send accepts (not client decrypt)",
        }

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
        results["samples"]["group_fanout_two_recipients_ms"] = {
            "recipients": 2,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "measures": "two pairwise sealed submissions",
        }

        chunk = protocol.XFTP_CHUNK_SIZES[0]
        auth = pq_auth.auth_payload(
            "smokealice",
            alice["sig"]["secret_seed"],
            purpose="xftp-create",
            params={"chunk_size": chunk, "n_chunks": 1},
        )
        t0 = time.perf_counter()
        st, xf = _post(f"{base}/xftp/create", auth)
        results["samples"]["xftp_create_ms"] = {
            "status": st,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "file_id": xf.get("file_id"),
            "measures": "XFTP slot creation only",
        }
        # Small one-chunk put + get (representative transfer, not max-size throughput).
        file_id = xf["file_id"]
        put_secret = xf["put_secret"]
        get_secret = xf["get_secret"]
        key = os.urandom(32)
        plain = b"\x05" * chunk
        blob = protocol.xftp_seal_chunk(
            plain, key, 0, file_id=file_id, suite=protocol.XFTP_SUITE_V2
        )
        t0 = time.perf_counter()
        put_st, _ = _put(
            f"{base}/xftp/{file_id}/0",
            blob,
            {"X-Sealed-Put": put_secret, "Content-Type": "application/octet-stream"},
        )
        get_st, got = _get(
            f"{base}/xftp/{file_id}/0",
            {"X-Sealed-Get": get_secret},
        )
        open_plain = protocol.xftp_open_chunk(
            got, key, 0, file_id=file_id, suite=protocol.XFTP_SUITE_V2
        )
        results["samples"]["xftp_small_transfer_ms"] = {
            "put_status": put_st,
            "get_status": get_st,
            "chunk_bytes": chunk,
            "roundtrip_ok": open_plain == plain,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "measures": "one min-size chunk put+get+open",
        }

        import keyfile
        import pq_client

        tmp = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
        tmp.close()
        keys = pq_client.serialize_keys_for_keyfile(alice)
        cold = []
        for _ in range(3):
            t0 = time.perf_counter()
            keyfile.save_keyfile(tmp.name, "smokealice", keys, "bench-pass", {"seen": []})
            cold.append((time.perf_counter() - t0) * 1000)
        results["samples"]["keyfile_persist_cold_ms"] = {
            "n": len(cold),
            "mean": round(statistics.mean(cold), 2),
            "min": round(min(cold), 2),
            "max": round(max(cold), 2),
            "measures": "cold PBKDF2 + encrypt + atomic write",
        }
        session = keyfile.save_keyfile(
            tmp.name, "smokealice", keys, "bench-pass", {"seen": []}
        )
        warm = []
        for i in range(5):
            t0 = time.perf_counter()
            keyfile.save_keyfile(
                tmp.name,
                "smokealice",
                keys,
                "bench-pass",
                {"seen": [str(i)]},
                session=session,
            )
            warm.append((time.perf_counter() - t0) * 1000)
        results["samples"]["keyfile_persist_warm_ms"] = {
            "n": len(warm),
            "mean": round(statistics.mean(warm), 2),
            "min": round(min(warm), 2),
            "max": round(max(warm), 2),
            "measures": "cached session key — no PBKDF2",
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
