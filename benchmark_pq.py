"""PQ seal / fan-out microbenchmarks (PQC-M08-01).

Compares against docs/PERFORMANCE_BUDGETS.md provisional gates.
Does not loosen budgets when slow — exits non-zero on gate failure.
"""
from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone

import pq_client
import pq_identity


def _env():
    info = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "commit": os.popen("git rev-parse HEAD 2>/dev/null").read().strip() or "unknown",
    }
    try:
        info["cryptography"] = __import__("importlib.metadata", fromlist=["version"]).version(
            "cryptography"
        )
    except Exception:
        info["cryptography"] = None
    return info


def _timed(fn, n=25, warmup=3):
    for _ in range(warmup):
        fn()
    xs = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        xs.append((time.perf_counter() - t0) * 1000)
    xs.sort()
    return {
        "n": n,
        "mean_ms": round(statistics.mean(xs), 3),
        "p50_ms": round(statistics.median(xs), 3),
        "p95_ms": round(xs[int(0.95 * (n - 1))], 3),
        "max_ms": round(xs[-1], 3),
    }


def main():
    env = _env()
    alice = pq_identity.generate_pq_identity()
    bob = pq_identity.generate_pq_identity()
    bob_bundle = pq_identity.sign_identity_bundle("bobby", bob)
    alice_bundle = pq_identity.sign_identity_bundle("alice", alice)
    msg = "x" * 1024

    def seal():
        envlope, err = pq_client.seal_message(
            msg,
            sender_keys=alice,
            recipient_pubs=bob_bundle,
            sender="alice",
            recipient="bobby",
        )
        assert err is None and envlope

    sealed, _ = pq_client.seal_message(
        msg,
        sender_keys=alice,
        recipient_pubs=bob_bundle,
        sender="alice",
        recipient="bobby",
    )

    def open_one():
        pt, ok, reason = pq_client.open_message(
            sealed,
            recipient_keys=bob,
            sender_pubs=alice_bundle,
            expected_recipient="bobby",
        )
        assert ok and pt == msg

    members = [pq_identity.generate_pq_identity() for _ in range(32)]
    bundles = [
        pq_identity.sign_identity_bundle(f"user{i:02d}", m) for i, m in enumerate(members)
    ]
    sender = pq_identity.generate_pq_identity()

    def fanout(n):
        def _run():
            for b in bundles[:n]:
                e, err = pq_client.seal_message(
                    "hello",
                    sender_keys=sender,
                    recipient_pubs=b,
                    sender="alice",
                    recipient=b["username"],
                )
                assert err is None and e

        return _run

    results = {
        "env": env,
        "suite": "sealed-pq-v1",
        "plaintext_bytes": 1024,
        "dm_seal_1kib": _timed(seal, n=25),
        "dm_open_1kib": _timed(open_one, n=25),
        "fanout_n8": _timed(fanout(8), n=15, warmup=2),
        "fanout_n32": _timed(fanout(32), n=10, warmup=1),
        "budgets_ms": {
            "dm_seal_p95": 50,
            "dm_open_p95": 50,
            "fanout_n32_p95": 2000,
        },
    }
    gates = []
    if results["dm_seal_1kib"]["p95_ms"] > 50:
        gates.append("dm_seal_p95")
    if results["dm_open_1kib"]["p95_ms"] > 50:
        gates.append("dm_open_p95")
    if results["fanout_n32"]["p95_ms"] > 2000:
        gates.append("fanout_n32_p95")
    results["gate_failures"] = gates
    print(json.dumps(results, indent=2))
    out = os.environ.get("SEALED_PQ_BENCH_OUT")
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
            f.write("\n")
    if gates:
        print("BUDGET GATE FAILURES:", ", ".join(gates), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
