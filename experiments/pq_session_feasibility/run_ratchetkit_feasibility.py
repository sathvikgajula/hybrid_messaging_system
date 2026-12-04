#!/usr/bin/env python3
"""Isolated COR-12/13 feasibility harness using ratchetkit (optional AGPL dep).

NOT imported by client_gui / client_app / server.
Does NOT prove protocol security or authorize operational use.

Cipher note (ratchetkit 3.0.0): CipherAlg.AES256 uses AES-CTR with an
HMAC-derived synthetic IV (SIV-style), NOT AES-256-GCM. This harness does
not claim GCM equivalence with Sealed's operational AEAD.
"""
from __future__ import annotations

import json
import platform
import statistics as st
import sys
import time
from importlib.metadata import PackageNotFoundError, version


PAYLOAD_32 = b"x" * 32
assert len(PAYLOAD_32) == 32


def _fail(msg: str) -> int:
    print(json.dumps({"ok": False, "error": msg}, indent=2), file=sys.stderr)
    return 1


def main() -> int:
    try:
        from ratchetkit.errors import DuplicateMessage
        from ratchetkit.keys.identity import IdentityKeyPair
        from ratchetkit.keys.prekey import OneTimePreKey, SignedPreKey
        from ratchetkit.session import Session
        from ratchetkit.suite import CipherAlg, HashAlg, KeyExchangeAlg, SigningAlg
        from ratchetkit.suite.double import CryptoSuiteDoubleRatchet
    except ImportError as e:
        print(
            "Optional dependency missing. Install in an isolated venv:\n"
            "  python3 -m venv .venv-session\n"
            "  .venv-session/bin/pip install 'ratchetkit==3.0.0' 'cryptography>=45'\n"
            f"Import error: {e}",
            file=sys.stderr,
        )
        return 2

    try:
        rk_ver = version("ratchetkit")
    except PackageNotFoundError:
        rk_ver = "unknown"
    if rk_ver != "3.0.0":
        return _fail(f"expected ratchetkit==3.0.0, found {rk_ver}")

    suite = CryptoSuiteDoubleRatchet(
        digest=HashAlg.SHA256,
        cipher=CipherAlg.AES256,  # AES-CTR + HMAC-SIV — not AES-GCM
        key_exchange=KeyExchangeAlg.MLKEM768,
        signing=SigningAlg.MLDSA65,
    )

    functional: list[str] = []
    adversarial: list[str] = []
    persistence: list[str] = []
    not_established: list[str] = [
        "forward_secrecy",
        "post_compromise_security",
        "physical_memory_erasure",
        "durable_atomic_session_plus_outbox_persistence",
        "one_time_prekey_atomic_relay_consumption",
        "protocol_security_proof",
        "Signal_Triple_Ratchet",
        "AES-256-GCM_equivalence",
        "independent_security_audit",
        "operational_integration",
    ]

    init_ms: list[float] = []
    accept_ms: list[float] = []
    init_wire: list[int] = []
    steady_ms: list[float] = []
    wire_bytes: list[int] = []
    state_a_sizes: list[int] = []
    state_b_sizes: list[int] = []

    for trial in range(8):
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
        if pt != b"async-hello":
            return _fail("accept plaintext mismatch")
        functional.extend(
            ["session_establishment", "asynchronous_initiation_via_prekey_bundle"]
        )
        init_wire.append(len(initial.to_bytes()) + len(first.to_bytes()))

        # OPK one-time reuse: only count as demonstrated if a *documented*
        # ratchet error is raised. Unrelated exceptions must not pass the claim.
        # Relay-atomic OPK consumption is NOT tested here (Sealed responsibility).
        from ratchetkit.errors import InvalidKey, InvalidMessage, RatchetError

        alice2, initial2 = suite.initiate(IdentityKeyPair.generate(suite), bundle)
        first2 = alice2.encrypt(b"second-attempt")
        try:
            suite.accept(bob_id, spk, initial2, first2, our_one_time_prekey=opk)
        except (InvalidKey, InvalidMessage, DuplicateMessage) as e:
            adversarial.append(
                f"one_time_prekey_local_reuse_rejected:{type(e).__name__}"
            )
        except RatchetError as e:
            # Broader library error — record type, still not a Sealed relay claim.
            adversarial.append(
                f"one_time_prekey_local_reuse_rejected:{type(e).__name__}"
            )
        except Exception as e:
            return _fail(
                "OPK reuse raised unexpected non-ratchet exception "
                f"{type(e).__name__}: {e}"
            )
        else:
            if "one_time_prekey_local_reuse_rejected" not in not_established:
                not_established.append("one_time_prekey_local_reuse_rejected")

        for i in range(5):
            if bob.decrypt(alice.encrypt(f"a{i}".encode())) != f"a{i}".encode():
                return _fail("sequential alice→bob decrypt mismatch")
            if alice.decrypt(bob.encrypt(f"b{i}".encode())) != f"b{i}".encode():
                return _fail("sequential bob→alice decrypt mismatch")
        functional.extend(
            ["independent_sender_recipient_state", "sequential_message_exchange"]
        )

        batch = [alice.encrypt(f"o{i}".encode()) for i in range(5)]
        if bob.decrypt(batch[4]) != b"o4":
            return _fail("out-of-order decrypt failed for last")
        if bob.decrypt(batch[1]) != b"o1":
            return _fail("out-of-order decrypt failed for middle")
        if bob.decrypt(batch[0]) != b"o0":
            return _fail("out-of-order decrypt failed for first")
        functional.append("out_of_order_delivery")

        try:
            bob.decrypt(batch[4])
        except DuplicateMessage:
            adversarial.append("duplicate_delivery_raises_DuplicateMessage")
        else:
            return _fail(
                "duplicate delivery did not raise ratchetkit.errors.DuplicateMessage"
            )

        ba, bb = alice.to_bytes(), bob.to_bytes()
        # Never print private session blobs — sizes only.
        state_a_sizes.append(len(ba))
        state_b_sizes.append(len(bb))
        a2 = Session.from_bytes(ba)
        b2 = Session.from_bytes(bb)
        if b2.decrypt(a2.encrypt(b"reload")) != b"reload":
            return _fail("serialize/reload roundtrip failed")
        persistence.extend(
            ["in_memory_session_state_serialization", "in_memory_session_state_reload"]
        )

        # Orphan encrypt advances local send state; peer can still decrypt a
        # later message. This is NOT a durable crash / fsync transaction test.
        _orphan = a2.encrypt(b"orphan")
        if b2.decrypt(a2.encrypt(b"next")) != b"next":
            return _fail("post-orphan encrypt decrypt failed")
        functional.append(
            "orphan_local_encrypt_peer_continues_without_that_ciphertext"
        )

        samples: list[float] = []
        for i in range(30):
            t0 = time.perf_counter()
            msg = a2.encrypt(PAYLOAD_32)
            if b2.decrypt(msg) != PAYLOAD_32:
                return _fail("steady-state payload mismatch")
            samples.append((time.perf_counter() - t0) * 1000)
            if i == 0:
                wire_bytes.append(len(msg.to_bytes()))
        steady_ms.append(st.median(samples))
        functional.append("steady_state_encrypt_decrypt_32B_payload")

        # Explicit: ordinary message exchange does NOT demonstrate FS/PCS.
        # Chain advancement is observed only as successful sequential decrypts.

    def _uniq(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for x in items:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    report = {
        "ok": True,
        "operational_activation": False,
        "candidate": {
            "package": "ratchetkit",
            "version": rk_ver,
            "protocol": "library Double Ratchet (KEM path) — NOT Signal Triple Ratchet",
            "suite": "CryptoSuiteDoubleRatchet",
            "kem": "ML-KEM-768",
            "sig": "ML-DSA-65",
            "digest": "SHA-256",
            "cipher": "AES-256-CTR with HMAC synthetic-IV (SIV-style); NOT AES-256-GCM",
            "license": "AGPL-3.0-only",
            "security_review_evidence": "none independently published for this package",
        },
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "categories": {
            "functional_behavior_demonstrated": _uniq(functional),
            "adversarial_behavior_tested": _uniq(adversarial),
            "persistence_behavior_tested": _uniq(persistence),
            "security_property_supported_by_reviewed_protocol_analysis": [],
            "security_property_not_established": _uniq(not_established),
            "operational_integration": "unavailable",
        },
        "microbench_medians": {
            "note": (
                "Library-only microbench; excludes relay auth, JSON/Base64 envelope "
                "encoding, and Sealed persistence. Payload is exactly 32 bytes to "
                "align plaintext size with sealed-pq-v1 comparison notes — wire "
                "formats remain non-equivalent."
            ),
            "handshake_initiate_ms": round(st.median(init_ms), 3),
            "handshake_accept_ms": round(st.median(accept_ms), 3),
            "initial_handshake_wire_bytes": int(st.median(init_wire)),
            "steady_encrypt_decrypt_ms": round(st.median(steady_ms), 3),
            "steady_wire_bytes": int(st.median(wire_bytes)),
            "session_state_alice_bytes": int(st.median(state_a_sizes)),
            "session_state_bob_bytes": int(st.median(state_b_sizes)),
        },
        "private_state_in_output": False,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
