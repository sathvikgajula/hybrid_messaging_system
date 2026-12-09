# Private Contact Discovery Alternatives Evaluation (V2.1 P11)

> **Status: Research-only evaluation (`-DSEALED_RESEARCH_DISCOVERY=OFF` by default).** Sealed V2's operational default remains **zero-server local contact invitations / QR codes + out-of-band 60-digit safety numbers**. No server-side contact graph discovery is activated.

## 1. Problem Statement & Threat Model

Contact discovery allows a user to resolve a peer's handle or identifier to a verified post-quantum identity anchor (`AccountId`, `ML-DSA-65` root key, `SLH-DSA-SHAKE-192s` recovery anchor) without exposing the user's social graph to an untrusted directory server.

An untrusted or compromised directory operator may attempt:
1. **Passive social-graph harvesting:** logging which contacts a client queries or correlating address-book intersection sets.
2. **Dictionary / enumeration attacks:** reversing salted or truncated hashes over low-entropy identifiers (phone numbers, short handles).
3. **Active equivocation / key substitution:** returning a forged identity key for a target handle (mitigated by Sealed's 3-of-4 Byzantine witness `SLCP3` checkpoints + `SLTT1` inclusion proofs + out-of-band safety numbers).

## 2. Comparative Architecture Matrix

| Approach | Post-Quantum? | Trust Model | Client Bandwidth | Server CPU | Privacy vs. Operator | Sealed Recommendation |
|---|---|---|---|---|---|---|
| **Local Invite / QR + Safety Number** (*Sealed default*) | **Yes** (FIPS 204/205) | Zero server trust | 0 B directory query | 0 | Zero social-graph leakage | **Recommended default** for Sealed V2 |
| **Hashed-bucket / k-anonymous prefix** | Yes (SHA-256) | Honest-but-curious | Small (~KiB) | Tiny | **Broken** for low-entropy phone numbers / dictionary handles | **Rejected** for sensitive contact lists |
| **2-Server Non-Colluding PIR (XOR / DPF-PIR)** | **Yes** (information-theoretic / symmetric PRG) | **2 non-colluding operators** (collusion breaks query privacy) | `~O(log N)` query (DPF) or `N/8` B (raw XOR); `O(1)` response | Fast linear XOR scan (~10+ GB/s) | Private iff the two operators do NOT collude | Viable research option if paired with Sealed's multi-operator diversity |
| **Single-Server Lattice PIR (SimplePIR / DoublePIR / FrodoPIR)** | **Yes** (LWE / RLWE) | **Single untrusted server** (zero non-collusion needed) | Offline hint (~16–121 MB @ 1 GB DB); ~242 KB/query | Memory-bandwidth-bound (~10 GB/s/core linear scan) | Cryptographically private against single server | **Leading research candidate** if server-assisted private lookup is ever required |
| **OPRF / Unbalanced PSI** | **Classical RFC 9497 VOPRF is NOT PQ!** Lattice/isogeny PQ-OPRF is early unstandardized research | Single server | Low upload for RLWE-PSI; higher for generic PQ-OPRF | Moderate–High (RLWE poly ops) | Private set intersection; still leaks intersection cardinality & query timing | **Do NOT use classical Ristretto/P-256 OPRF**; monitor PQ-PSI standardization |
| **FHE-based Discovery** | Yes (RLWE/LWE) | Single server (**vulnerable to CCA1/reaction attacks without vFHE**) | High (ciphertext expansion) | Very High (homomorphic equality/circuit) | Requires vFHE (P12) against malicious server | **Strictly dominated** by SimplePIR/DoublePIR for lookup queries |

## 3. Isolated Local Benchmark Measurements (V3 Corrected Scope & Anti-DCE)

Measured on Apple M1 (macOS 15.5 arm64, Apple Clang 17 Release, OpenSSL 3.6.2) via isolated `native/research/contact_discovery/discovery_bench.cpp` (`-DSEALED_RESEARCH_DISCOVERY=ON`, raw CSV [`native/bench/v2-04-contact-discovery-macos-arm64.csv`](../../native/bench/v2-04-contact-discovery-macos-arm64.csv)):

> **Scope Honesty Correction (V3):** Earlier V2.1 numbers labeled a `u32` matrix-vector multiply as `"SimplePIR LWE scan"` and folded only `ans[0]` into the anti-DCE sink. V3 separates (a) a **complete cryptographic SimplePIR LWE round-trip** (`simplepir_lwe_full_roundtrip_n128` — real random `A`, secret `s`, bounded noise `e`, hint `H = D*A`, online query `q = A*s + e + Delta*e_col`, server `ans = D*q`, and client LWE decryption asserting exact byte recovery) from (b) the **server `u32` matrix-vector memory-bandwidth arithmetic kernel** (`u32_matvec_bandwidth_kernel_not_full_pir`, anti-DCE full-vector checksum, explicitly NOT a complete cryptographic PIR protocol).

| Scheme | Scope Honesty | Records ($N$) | DB Size | Offline Hint | Online Wire | Server Scan / Verify Time | Throughput |
|---|---|---:|---:|---:|---:|---:|---:|
| Local QR/Invite (`ML-DSA-65` + handle) | Complete PQ default | — | 0 B | 0 B | 0 B | 197.64 µs (client) | — |
| SimplePIR LWE Full Round-Trip (`n_lwe=128`) | Complete LWE query+scan+decrypt | 1,000 | 64 KB | 126.5 KiB | 2,024 B | 4.85 µs (q=2.16 µs, dec=0.04 µs) | 13.19 GB/s |
| 2-Server XOR-PIR (non-colluding) | Complete 2-server IT-PIR | 1,000 | 64 KB | 0 B | 384 B | 1.11 µs | 57.42 GB/s |
| `u32` MatVec Bandwidth Kernel | Arithmetic kernel ONLY (not full PIR) | 1,000 | 64 KB | 504 KiB (modeled) | 1,012 B (modeled) | 1.52 µs | 42.09 GB/s |
| 2-Server XOR-PIR (non-colluding) | Complete 2-server IT-PIR | 10,000 | 640 KB | 0 B | 2,640 B | 18.92 µs | 33.82 GB/s |
| `u32` MatVec Bandwidth Kernel | Arithmetic kernel ONLY (not full PIR) | 10,000 | 640 KB | 1,600 KiB (modeled) | 3,200 B (modeled) | 14.82 µs | 43.18 GB/s |
| 2-Server XOR-PIR (non-colluding) | Complete 2-server IT-PIR | 100,000 | 6.4 MB | 0 B | 25,136 B | 528.42 µs | 12.11 GB/s |
| `u32` MatVec Bandwidth Kernel | Arithmetic kernel ONLY (not full PIR) | 100,000 | 6.4 MB | 5,060 KiB (modeled) | 10,120 B (modeled) | 205.17 µs | 31.20 GB/s |

## 4. Architectural Conclusion (V2.1 P11)

1. **Keep local private invitations + anti-confusable handles + 60-digit safety numbers as the operational default.** Zero server contact graph is strictly superior in privacy, latency, battery, and simplicity whenever users can exchange an invite link/QR or verify a handle via witness-attested checkpoints.
2. **Never deploy classical elliptic-curve OPRF (RFC 9497) in Sealed's PQ profile.**
3. **If server-assisted private lookup is ever approved in a future milestone**, prefer **single-server lattice PIR (SimplePIR/DoublePIR)** or **2-server DPF-PIR across strictly independent operators**, paired with Sealed's 3-of-4 witness-signed Merkle root so retrieved records remain cryptographically authenticated against active server equivocation.

Related issues: #72, #81. Acceptance remains outstanding (research-only; unactivated).
