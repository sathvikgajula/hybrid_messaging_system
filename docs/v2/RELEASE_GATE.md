# System and release acceptance (V2-14)

Checklist for independently executable verification. Items marked **done** have integrated evidence on `main`; others remain open or blocked on external/owner gates. No production activation while Gates D/G, permissionless admission, CI Tink packaging approval, mobile hardware verification, or independent security review remain unmet.

| Area | Status | Notes |
|---|---|---|
| NIST/provider vectors + refusal | done | V2-01 (`native-primitives`, `provider-refusal`, `python-native-profile`) |
| Encrypted vault crash/reopen + schema v4 | done | V2-02 + PR #106/#111 (`vault-restarts`, `shared-client-core`, SLWK v2 Argon2id) |
| Transactional SQLite WAL mailbox + ML-DSA receipts | done | V2-08 PR #107 (`mailbox-harness`, `mailbox-restarts`, zero persisted bearer tokens) |
| Framing + network wire fuzzing (libFuzzer) | done | V2-03 + V2-14 (`sealed-framing-fuzz` 50k runs, `sealed-network-fuzz` 50k runs locally + Ubuntu CI) |
| ASan/UBSan native (Linux CI + local macOS) | done | workflow sanitizer job + local ASan/UBSan across all modified targets |
| Pure-PQ TLS + H2 TCP + H3 UDP loopback | partial | PRs #105/#108 (`pure-pq-transport`, `controlled-e2e-mailbox-rpc`); WAN loss soak & directory trust rotation open |
| Controlled multi-node directory + witness quorum | done | V2-13 PR #109 (`controlled-network`, independent authority issuer, 2-of-3 witness quorum, equivocation) |
| Tink streaming files + 3-of-5 striped RS + 4 GiB soak | partial | V2-09 PR #110 (`streaming-files-engine`, bidirectional `tink-cc` v2.4.0 interop, genuine 4 GiB soak 108.81 s / 14.38 MiB OS max RSS); CI Tink pin & relay soak open |
| Encrypted ML-DSA device linking + CLI/Qt desktop parity | partial | V2-04/10 PR #111 (schema v4, `SLNK2` expiring offers, interactive Qt desktop + CLI); messaging send disabled while Gates D/G closed |
| Mobile C ABI + SwiftPM + Android JNI | partial | V2-11 PRs #106/#111 (`mobile-abi` CTest, SwiftPM `SealedMobile` builds cleanly); physical Secure Enclave / StrongBox & battery measurements open |
| SFrame media harness hardening | partial | V2-12 PR #112 (overflow/DoS/SFU bounds/cleansing fixed, RFC 9605 Sec 4.4.2 cross-check); `cisco/sframe` pin & PQ call keying blocked on Gates D/G |
| Dependency-derived CycloneDX 1.5 SBOM | done | `native/tools/generate_sbom.py` → `native/bench/sbom-cyclonedx.json` (`sbom-generator-verify` CTest, 259 components, enforces zero AGPL/GPL in product targets) |
| Reproducible native system benchmarks | done | `native/bench/system_bench.cpp` → `native/bench/v2-14-system-macos-arm64.csv` (see table below) |
| V1 Python regression baseline | done | `300 passed, 6 subtests passed, 0 failures, 0 skips` on `.venv-pqc` |
| Cross-platform release installers & PQ update chain | open | requires signing keys & release engineering approval |
| Independent crypto/systems security review | open | external prerequisite; must not be claimed until performed |
| Formal models of selected messaging protocols | blocked | awaiting Gate D / Gate G finalized protocol selection |
| Public deployment / live user migration | forbidden without owner authorization | |

## Reproducible native system benchmarks (local)

Host: Apple M1, macOS 15.5 arm64, Apple Clang 17 Release, OpenSSL 3.6.2, SQLCipher 4.21.0, `libnghttp2` 1.69.0, `libnghttp3` 1.15.0.
Raw samples: [v2-14-system-macos-arm64.csv](../../native/bench/v2-14-system-macos-arm64.csv) (SHA-256 `2402b0f27c76ec3e9f88841f10d289ac3c6152c18db8217f7b8db70e2705b269`).

| Benchmark | Payload | Samples | p50 (µs) | p95 (µs) | p99 (µs) |
|---|---:|---:|---:|---:|---:|
| SQLCipher `stage_verified + complete_received` @ 1,000 rows | 2 KiB | 100 | 223.5 | 333.2 | 431.2 |
| SQLCipher `stage_verified + complete_received` @ 10,000 rows | 2 KiB | 100 | 265.0 | 363.3 | 495.0 |
| SQLite WAL mailbox `PUT` + ML-DSA-65 signed receipt | 4 KiB | 100 | 1,015.1 | 1,847.4 | 2,635.4 |
| Offline ML-DSA-65 `verify_receipt()` | 4 KiB | 100 | 127.6 | 139.2 | 155.8 |
| SQLite WAL mailbox `GET` | 4 KiB | 100 | 111.2 | 212.8 | 2,555.8 |
| Pure-PQ TLS 1.3 + TCP `127.0.0.1` HTTP/2 (`nghttp2`) full RPC | 4 KiB | 20 | 1,287.4 | 2,402.2 | 2,402.2 |
| Pure-PQ OpenSSL QUIC + UDP `127.0.0.1` HTTP/3 (`nghttp3`, addr val) RPC | 4 KiB | 20 | 3,683.2 | 5,428.0 | 5,428.0 |
| Tink `AES256_GCM_HKDF_1MB` + striped 3-of-5 RS `seal_and_shard` | 16 MiB | 5 | 69,412.3 | 75,371.6 | 75,371.6 |
| Striped 3-of-5 RS reconstruct + Tink decrypt + SHA-256 verify | 16 MiB | 5 | 75,407.8 | 81,667.0 | 81,667.0 |

Note: Single-host loopback measurements exclude WAN latency, packet loss, NAT traversal, and multi-tenant server contention. Full 4 GiB soak measurements are recorded in [FILES_GATE.md](FILES_GATE.md).

Related issue: #82. Acceptance remains outstanding.
