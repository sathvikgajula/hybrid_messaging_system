# Verifiable Fully Homomorphic Encryption (vFHE) Research Evaluation (V2.1 P12)

> **Status: Research-only evaluation.** Zero FHE or vFHE libraries are linked into any Sealed product binary. **vFHE is NOT authorized or justified for normal Sealed message delivery, routing, or client search.**

## 1. Confidentiality vs. Computation Integrity (Why Plain FHE Fails Under Active Adversaries)

Standard Fully Homomorphic Encryption schemes (BGV, BFV, CKKS, TFHE) target **IND-CPA confidentiality** under an **honest-but-curious (semi-honest)** evaluator. They are intentionally **malleable** so an untrusted server can evaluate circuits on ciphertexts without the decryption key.

As formalized by **Viand, Knabenhans, and Hithnawi** (*Verifiable Fully Homomorphic Encryption*, ETH Zürich) and subsequent maliciously-secure vFHE work:

1. **Missing integrity enables CCA1 / reaction-based secret-key recovery:** A malicious server can subtly perturb noise budgets, swap evaluation keys, or inject crafted malformed ciphertexts and observe whether the client accepts, rejects, retries, or emits an error/timing reaction. Across repeated queries, this decryption/reaction oracle leaks noise/secret-key bits and leads to **full secret-key recovery**, completely breaking confidentiality!
2. **Why Seal/OpenFHE/TFHE-rs defaults are insufficient against Sealed's untrusted-relay threat model:** Sealed assumes untrusted, actively malicious infrastructure operators. Deploying honest-but-curious FHE against a malicious relay **weakens** security relative to simple end-to-end AEAD (`AES-256-GCM`) unless cryptographic verifiability prevents decryption of unverified server outputs.

## 2. Reviewed Open-Source FHE Library Survey

| Library | License | Schemes | Default Security Model | Built-in Malicious vFHE? | Notes for Sealed |
|---|---|---|---|---|---|
| **OpenFHE** | BSD-2-Clause | BGV, BFV, CKKS, FHEW/TFHE, Threshold FHE | IND-CPA (semi-honest; CKKS requires flooding/noise-drowning mitigations even for passive IND-CPA^D) | **No** (external proof/MAC layer required) | Mature C++20/23 library; large RNS/NTT codebase; heavy eval/bootstrapping keys (tens to hundreds of MB) |
| **Microsoft SEAL** | MIT | BFV, BGV, CKKS | IND-CPA (semi-honest) | **No** | Clean C++ API without bootstrapping; unsuitable for deep circuits without switching schemes |
| **TFHE-rs** (Zama) | BSD-3-Clause-Clear | TFHE / PBS (boolean & small-integer gates) | IND-CPA (semi-honest) | **No** (external ZK/vFHE verification required) | Fast programmable bootstrapping for small comparisons/LUTs; Rust dependency; large bootstrapping keys (~tens of MB) |

## 3. Mandatory Cryptographic Binding Requirements for Maliciously-Secure vFHE

If vFHE were ever evaluated for a bounded server-side computation in Sealed, the verification proof $\pi$ MUST satisfy **all six** binding properties **before** the client invokes FHE decryption (zero decryption-oracle exposure):

1. **Program / circuit binding:** $\pi$ commits to the exact authorized circuit/program digest $H(P)$, preventing the server from running a key-probing circuit instead of the requested query.
2. **Parameter & modulus binding:** $\pi$ binds the exact LWE/RLWE ring dimension, ciphertext moduli, and noise-growth bounds.
3. **Evaluation-key commitment:** $\pi$ binds the client's public evaluation/relinearization/bootstrapping key commitment $H(\text{evk})$, preventing key-substitution attacks.
4. **Input ciphertext binding:** $\pi$ binds the exact authenticated client input ciphertext(s) $H(c_{\text{in}})$ (paired with client-side ciphertext well-formedness proofs where required by multi-party models).
5. **Output ciphertext binding:** $\pi$ binds the exact output ciphertext $H(c_{\text{out}})$ returned to the client.
6. **Context & freshness binding:** $\pi$ binds `(session_id, epoch, query_nonce)` to prevent cross-context replay.

**Critical trap — rejecting naive "generic zk-STARK over FHE" claims:**
Simply running an OpenFHE or TFHE-rs evaluator inside a general-purpose RISC-V zkVM STARK (e.g., RISC Zero) multiplies FHE's already heavy polynomial NTT / bootstrapping cost by another $10^3\times$–$10^6\times$ proving overhead, making latency and memory completely unusable for interactive messaging. Practical vFHE requires specialized ring-compatible proof systems (e.g., lattice-friendly polynomial IOPs / Greco- or Labrador-style homomorphic proofs or homomorphic MACs), which remain active academic research without finalized standards or audited production libraries.

## 4. Evaluation of Concrete Messaging Use Cases vs. Simpler Alternatives

| Candidate Use Case | vFHE Cost & Complexity | Simpler Sealed Alternative | Verdict |
|---|---|---|---|
| **Normal 1:1 / group message delivery** | Unusable (MB-scale keys/ciphertexts, seconds–hours of vFHE proving) | Pure-PQ E2EE (`AES-256-GCM` / `ML-KEM-768` / `MLS 0x0021`) + opaque mailbox | **Reject vFHE** (zero benefit over opaque E2EE) |
| **Encrypted message history search** | Multi-second server vFHE + huge evaluation keys + reaction-attack surface | **Local SQLCipher encrypted vault search** (`sealed-vault`, sub-ms, 0 B network, zero server exposure) | **Reject vFHE** (client-local search dominates) |
| **Private contact lookup** | Heavy FHE equality circuit + malicious-server proof overhead | **Local QR/invite** (default) or **SimplePIR/DoublePIR + witness Merkle proof** (P11) | **Reject vFHE** (strictly dominated by P11) |
| **Server-side encrypted spam/abuse scoring** | Research-only; evaluation keys & proof times exceed mobile/relay budgets | Rate-limited capabilities (P09) + client-side filtering + future Gate P anonymous credits (P10) | **Research-only; do not adopt** |

## 5. Architectural Decision (V2.1 P12)

1. **Do NOT integrate OpenFHE, Microsoft SEAL, TFHE-rs, or any vFHE proof layer into Sealed V2.**
2. **Preserve Sealed's clean end-to-end architecture:** Untrusted relays store strictly opaque ciphertexts (`sealed-mailbox`), clients perform history search locally inside encrypted SQLCipher (`sealed-vault`), and any future server-assisted private lookup follows P11's PIR + witness-authenticated Merkle path rather than malicious-server-vulnerable FHE.

Related issues: #72, #81. Acceptance remains outstanding (research-only; rejected for operational messaging).
