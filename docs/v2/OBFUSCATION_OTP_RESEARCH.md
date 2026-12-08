# Program Obfuscation, One-Time Programs & Distributed-Trust Research (V2.1 P13)

> **Status: Research-only evaluation.** Zero obfuscation, white-box cryptography, or experimental iO/FE/WE code is used anywhere in Sealed. **Code obfuscation is strictly forbidden as a cryptographic key-protection mechanism.**

## 1. Fundamental Cryptographic Impossibility Results

When designing secure messaging clients, offline capability enforcement, and key storage on potentially compromised user endpoints, it is tempting to ask whether cryptographic program obfuscation or software-only "one-time programs" (OTPs) can protect secret keys or enforce single-use execution without server interaction or hardware security modules. Theoretical cryptography gives sharp negative boundaries:

1. **Impossibility of Virtual Black-Box (VBB) Obfuscation — Barak et al. (CRYPTO 2001 / JACM 2012):**
   - General-purpose VBB obfuscation (making a program leak no more than black-box oracle access) is **provably impossible**. There exist families of unlearnable functions for which *any* software representation leaks secret information to an adversary with white-box access to the binary.
   - **Engineering consequence:** White-box cryptography, binary packing, control-flow flattening, or proprietary anti-tamper obfuscators provide at most temporary reverse-engineering friction—never cryptographic confidentiality of embedded keys.

2. **Impossibility of Pure-Software One-Time Programs — Goldwasser, Kalai, Rothblum (CRYPTO 2008):**
   - A One-Time Program (OTP) allows a recipient to evaluate a function $f(x)$ on **at most one** chosen input $x$ and learn nothing about $f(x')$ for $x' \neq x$.
   - In pure software, **OTPs are impossible**: any adversary holding a software program can snapshot/clone its memory and disk state, run the program on $x_1$, restore the snapshot, and run the program again on $x_2$.
   - Achieving true OTPs requires **physical hardware assumptions** (e.g., One-Time Memories / hardware monotonic counters / tamper-resistant enclaves) or **external stateful enforcement** (such as an honest quorum or server tracking spent commitments).

3. **Indistinguishability Obfuscation (iO), Witness Encryption (WE), and Functional Encryption (FE):**
   - While **Jain–Lin–Sahai (STOC 2021)** constructed iO from four well-founded assumptions (LPN, PRG in $\text{NC}^0$, SXDH on bilinear pairings, and LWE), that construction relies on **classical bilinear pairings (SXDH)** and is **NOT post-quantum**.
   - Constructing post-quantum iO solely from standard lattice assumptions (such as plain LWE) remains an open research problem, and concrete circuit overhead of existing iO/WE/FE constructions ($>10^9\times$ blowup) makes them completely unusable for messaging clients or relays.

## 2. Why Sealed Rejects Obfuscation & How Sealed Solves Each Practical Need Instead

Every concrete operational problem where obfuscation or OTPs are sometimes mistakenly proposed is solved **strictly better, faster, and verifiably** by Sealed's implemented architecture:

| Security Requirement | Misguided Approach (Rejected) | Verified Sealed V2.1 Architecture |
|---|---|---|
| **Single-use relay deposit / fetch authorization** | Software-only OTP token | **Commitment-only single-use capabilities** (`sealed-mailbox`, P09): `SHA-256(token)` stored in SQLite WAL, `BEGIN IMMEDIATE` + `flock` atomic decrement, verified under 8-way concurrent races |
| **One-time prekey / device-link consumption** | Obfuscated keyfile / self-deleting script | **Encrypted SQLCipher v6 atomic transactions** (`sealed-client`, P09) + explicit documentation of offline snapshot-rollback boundary |
| **Protecting vault & identity keys at rest** | White-box crypto / obfuscated binary key | **Argon2id SLWK v2** ($\ge 64\text{ MiB}, t=3, p=4$) + **SQLCipher v6** + platform hardware key wrapping (macOS Keychain / iOS Secure Enclave / Android StrongBox/Keystore) |
| **Preventing single-operator equivocation / rollback** | Obfuscated trusted single server | **3-of-4 Byzantine witness quorums** (`SLCP3` / `SLEQ1`, operator-diversity enforcement, P04) + hash-chained checkpoints |
| **Offline account recovery without single-point exposure** | Hardcoded backdoor / obfuscated master key | **FIPS 205 `SLH-DSA-SHAKE-192s` offline recovery anchor** (`SLRA1` / `SLRR1`, P04) strictly separated from online `ML-DSA-65` keys |
| **Containing memory/parser compromise** | Obfuscated monolithic binary | **Narrow privilege & process isolation**: pipe-keyed `tink_stream_probe`, zero-key-export `sealed-mobile` C ABI, ASan/UBSan + libFuzzer wire parsers |

## 3. Architectural Decision (V2.1 P13)

1. **Never rely on code obfuscation or white-box cryptography** for key secrecy, credential protection, or anti-replay in Sealed.
2. **Never claim pure-software one-time program guarantees against an offline disk-cloning adversary.** Always state hardware monotonic counter or external stateful server/quorum prerequisites explicitly (see [SINGLE_USE_CAPABILITIES.md](SINGLE_USE_CAPABILITIES.md)).
3. **Continue monitoring post-quantum threshold cryptography and hardware-attested monotonic counters** as clean, standards-aligned future enhancements rather than iO/VBB obfuscation.

Related issues: #72, #76, #81. Acceptance remains outstanding (research-only; explicitly rejected for operational security claims).
