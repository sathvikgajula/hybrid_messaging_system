#!/usr/bin/env python3
"""Isolated COR-12/13 feasibility harness using ratchetkit (optional AGPL dep).

NOT imported by client_gui / client_app / server. Demonstrates runnable session
behaviors only — does not prove protocol security or authorize operational use.
"""
from __future__ import annotations

import json
import statistics as st
import sys
import time


def main() -> int:
    try:
        from ratchetkit.keys.identity import IdentityKeyPair
        from ratchetkit.keys.prekey import OneTimePreKey, SignedPreKey
        from ratchetkit.session import Session
        from ratchetkit.suite import CipherAlg, HashAlg, KeyExchangeAlg, SigningAlg
        from ratchetkit.suite.double import CryptoSuiteDoubleRatchet
    except ImportError as e:
        print(
            "Optional dependency missing. Install in an isolated venv:\n"
            "  pip install 'ratchetkit==3.0.0' 'cryptography>=45'\n"
            f"Import error: {e}",
            file=sys.stderr,
        )
        return 2

    suite = CryptoSuiteDoubleRatchet(
        digest=HashAlg.SHA256,
        cipher=CipherAlg.AES256,
        key_exchange=KeyExchangeAlg.MLKEM768,
        signing=SigningAlg.MLDSA65,
    )

    demonstrated: list[str] = []
    init_ms: list[float] = []
    accept_ms: list[float] = []
    init_wire: list[int] = []
    steady_ms: list[float] = []
    wire_bytes: list[int] = []
    state_a: list[int] = []
    state_b: list[int] = []
    dup_name = "?"

    for _ in range(8):
        bob_id = IdentityKeyPair.generate(suite)
        alice_id = IdentityKeyPair.generate(suite)
        spk = SignedPreKey.generate(1, bob_id, suite)
        opk = OneTimePreKey.generate(7, suite)
        bundle = suite.create_bundle(bob_id, spk, opk)

        t0 = time.perf_counter()
        alice, initial = suite.initiate(alice_id, bundle)
        init_ms.append((time.perf_counter() - t0) * 1000)
        first = alice.encrypt(b"async-hello")
        t0 = time.perf_counter()
        bob, pt = suite.accept(
            bob_id, spk, initial, first, our_one_time_prekey=opk
        )
        accept_ms.append((time.perf_counter() - t0) * 1000)
        assert pt == b"async-hello"
        demonstrated += ["session_establishment", "asynchronous_initiation"]
        init_wire.append(len(initial.to_bytes()) + len(first.to_bytes()))

        for i in range(5):
            assert bob.decrypt(alice.encrypt(f"a{i}".encode())) == f"a{i}".encode()
            assert alice.decrypt(bob.encrypt(f"b{i}".encode())) == f"b{i}".encode()
        demonstrated += ["independent_sender_recipient_state", "sequential_exchange"]

        batch = [alice.encrypt(f"o{i}".encode()) for i in range(5)]
        assert bob.decrypt(batch[4]) == b"o4"
        assert bob.decrypt(batch[1]) == b"o1"
        assert bob.decrypt(batch[0]) == b"o0"
        demonstrated.append("out_of_order_delivery")
        try:
            bob.decrypt(batch[4])
            dup_name = "accepted-bad"
        except Exception as e:  # noqa: BLE001 — feasibility probe
            dup_name = type(e).__name__
        demonstrated.append("duplicate_delivery_handling")

        ba, bb = alice.to_bytes(), bob.to_bytes()
        state_a.append(len(ba))
        state_b.append(len(bb))
        a2, b2 = Session.from_bytes(ba), Session.from_bytes(bb)
        assert b2.decrypt(a2.encrypt(b"reload")) == b"reload"
        demonstrated += ["session_state_serialization", "session_state_reload"]

        # Encrypt without peer consume; next message still decrypts (no claim of
        # durable crash atomicity beyond in-memory serialize/reload).
        _orphan = a2.encrypt(b"orphan")
        assert b2.decrypt(a2.encrypt(b"next")) == b"next"
        demonstrated.append("crash_consistent_update_behavior_partial")

        samples: list[float] = []
        for i in range(30):
            t0 = time.perf_counter()
            msg = a2.encrypt(b"payload-32-bytes-padding!!!!!!")
            b2.decrypt(msg)
            samples.append((time.perf_counter() - t0) * 1000)
            if i == 0:
                wire_bytes.append(len(msg.to_bytes()))
        steady_ms.append(st.median(samples))
        demonstrated.append("fresh_secret_contributions_via_ratchet")

    # Deduplicate demonstrated labels while preserving order.
    seen: set[str] = set()
    demo_unique = []
    for d in demonstrated:
        if d not in seen:
            seen.add(d)
            demo_unique.append(d)

    report = {
        "candidate": "ratchetkit==3.0.0 CryptoSuiteDoubleRatchet ML-KEM-768 + ML-DSA-65",
        "license": "AGPL-3.0-only",
        "operational": False,
        "handshake_initiate_ms_med": round(st.median(init_ms), 3),
        "handshake_accept_ms_med": round(st.median(accept_ms), 3),
        "initial_handshake_wire_bytes_med": int(st.median(init_wire)),
        "steady_encrypt_decrypt_ms_med": round(st.median(steady_ms), 3),
        "steady_wire_bytes_med": int(st.median(wire_bytes)),
        "session_state_alice_bytes_med": int(st.median(state_a)),
        "session_state_bob_bytes_med": int(st.median(state_b)),
        "duplicate_raises": dup_name,
        "demonstrated": demo_unique,
        "not_claimed": [
            "physical_memory_erasure",
            "protocol_security_proof",
            "Signal_wire_compatibility",
            "independent_security_audit",
            "fully_PQ_authenticated_PQXDH",
            "operational_integration",
        ],
        "fs_pcs_note": (
            "Ratcheting demonstrates forward-moving chain keys in software; "
            "FS/PCS against long-term KEM compromise are properties of the "
            "protocol design, not proven by this harness."
        ),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
