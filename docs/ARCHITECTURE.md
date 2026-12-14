# Zero-persistence, off-grid, quantum-resilient architecture

**Engineering specification · 14 December 2026 · research profile**

The target is an off-grid terminal that reconstructs data only while needed and protects capture, computation and rendering through the display panel. The normal macOS preview still uses a vault. The [Linux text terminal](VOLATILE_TERMINAL.md) locks process memory and disables dumps. Neither client qualifies as this profile. No switch enables the research code in either client.

## Implementation checklist

| Layer | Executable scope | Release blocker |
|---|---|---|
| A · Dynamic committees | Certified dealer selection, timeout agreement and masked recovery in a scheduler | Reviewed ACSS, distributed coin setup, durable votes and live reliable channels |
| B · Social accountability | Blind enrollment, MPC simulation, public collaborative proofs and weighted rules | Malicious-secure distributed inputs, tracing limitations and classical groups |
| C · Erasure-free refresh | Verification relations and Linux TPM 2.0 ESAPI backend exercised on libtpms | Physical evidence, crash safety, one-shot states and witness encryption |
| D · Terminal | NVIDIA transport, VRAM, protected scanout and HDCP evidence policy | Verified boot, attested memory, sensors, GPU, panel and hardware countermeasures |
| E · Transport | Linux Meshtastic serial and BLE adapters, disposable D2b veto drill, simulated media path | Radio interoperability, reliable delivery, optical and quantum hardware, calibration and site approval |
| F · Blind delegation | Client sequencing, job binding, trap gate and cleanup | An audited quantum client, remote executor and soundness model |

## Trust and data lifetime

The strict profile requires a measured read-only boot image, volatile working storage, no swap, hibernation, crash capture, shell history, persistent logs or recovery files, and locked, hardware-encrypted memory. Generate the boot memory key within the memory controller, bind it to fresh entropy and the PUF, then discard it on shutdown, loss of trust or tamper. Protect DMA, GPU buffers, camera, microphone, input, audio and the display path. Require measured evidence **before** processing user material. Clear temporary copies on exit. Power loss, remanence and physical tamper response need board-level validation.

Existing [D2b](v3/D2B_PROTOCOL_SPEC.md), SFrame, [in-memory attachment reconstruction](../native/include/sealed/streaming_files.hpp) and [guarded recovery](../native/include/sealed/guarded_recovery.hpp) retain their existing default formats. Weighted recovery adds a signed clause digest to the opt-in challenge. Erasure-coded shards contain ciphertext. The target requires committee shares to control key access. A production design must perform threshold use inside protected components without exporting a master secret. The synthetic arithmetic fixtures can hold secrets in one process and must never receive user data. Their OpenSSL BIGNUM operations are variable-time.

The [research code](../native/research/) is isolated under BUILD_TESTING, including an explicit Linux radio executable. No public IP, DNS, cloud, cellular or ISP transport is available in those interfaces. Blocking egress on a real host requires independent hardware and OS policy. The current test establishes D2b peers before testing hardware admission and cannot certify a stateless machine.

## A · Asynchronous committee transitions

[Committee code](../native/research/committee.hpp) implements the polynomial switch described in [CHURP](https://www2.eecs.berkeley.edu/Pubs/TechRpts/2019/Archive/EECS-2019-62.pdf#page=24). It uses a fixed fault parameter $t$, $n\ge 3t+1$, up to 32 members and a synthetic field of order $2^{521}-1$. Member positions are nonzero, one-based coordinates in an ordered, enrolled roster. Independent random bivariate contributions initialize one local row per member.

1. Bind the account, parent, next epoch, ordered roster and selected refresh dealers to a plan digest. Collect distinct ML-DSA votes from at least $n-t$ members of **each** committee using its own size. A vote for one side or parent cannot be counted on another. The host must prevent double voting across restarts.
2. A resident holds $B(i,Y)$ of bidegree $(t,2t)$ and sends only $B(i,j)$ to successor $j$. The successor interpolates $B(X,j)$ from $t+1$ matching source evaluations.
3. Each selected successor dealer independently samples $Q_d(X,Y)$ with $Q_d(0,0)=0$. Successor $j$ adds all agreed $Q_d(X,j)$ to its column. Require at least $t+1$ dealers. One honest, independently randomized contribution is essential.
4. Successor $j$ sends the refreshed column evaluated at $i$ to successor $i$. With $2t+1$ columns, $i$ recovers its refreshed row. The aggregate constant stays unchanged. Handoff never interpolates the secret at the origin.
5. Check the diagonal and all available extra evaluations. Accept out-of-order or duplicate records, report missing senders for retry, reject a stale plan or wrong recipient and stop on inconsistent evaluations. Two valid signatures on different commitments for the same slot constitute checkable equivocation evidence. No timeout proves misconduct.

The optimistic path needs eventual delivery, enough honest and consistent points, and every selected dealer. An unavailable selected dealer stalls it. Never switch dealer sets locally. [Optimistic asynchronous DPSS](https://opencryptology.org/2025/880/text) adds provable sharing, agreement and on-demand recovery. The current core lacks those protocols, verifiable zero constraints, a persistent common epoch tip and proof of convergence under Byzantine scheduling. Dual quorums alone cannot supply them. Old packets fail epoch checks. A copied threshold of old values can still reconstruct the old secret, and an attacker can operate outside the API. There is no unconditional liveness or physical invalidation guarantee.

### Scalar handoff and public commitment repair

[Hu et al.](https://opencryptology.org/2025/880/text) distinguish two communication budgets. The setup-assisted scheme achieves optimistic $O(\lambda n^2)$ bits. Their transparent variant uses Merkle vector commitments, Bulletproofs polynomial commitments and logarithmic multisignatures, costing $O(\lambda n^2\log n)$ optimistic bits and $O(\lambda n^3)$ worst-case bits. The latter is a bound for their complete protocol. Its discrete-log components do not establish a post-quantum result.

- [x] [Independent contributions and scalar handoff](../native/research/optimistic.hpp). At genesis sum contributions from an agreed $n-t$ dealers. Each dealer chooses an independent random degree-at-most-$t$ polynomial. No central dealer samples the aggregate secret. On transfer, each old dealer $i$ sets $f_i(0)=s_i$ and sends a single $f_i(j)$ to successor $j$. For a common set $I$ of $t+1$ old dealers, compute $s'_j=\sum_{i\in I} f_i(j)\prod_{k\in I, k\ne i} k/(k-i)$. Only test code reconstructs the secret to compare epochs.
- [x] Sign a Merkle root over the ordered public evaluations, round, sender and destinations. Verify each opening locally. Echo the hash of the selected roots, require $n'-t'$ distinct successor votes and permit one vote per live receiver. Source indices in this choice are distinct from the successor refresh indices in the existing bivariate plan. A signed retry returns only the original slot to its designated peer. The shared threshold parameter is fixed in this implementation.
- [x] [GetNewCom algebra](../native/research/new_commitments.hpp). Interpolate signed successor commitments in the exponent. A bad constant, inconsistent point or error switches to auxiliary openings. Validate Merkle paths, interpolate each selected dealer's column against the pinned parent commitment and combine in the exponent. Require a matching local share. A caller must pin the old vector, roots and common result. The [small test group](../native/research/commitment.hpp) uses $q=336(2^{521}-1)+1$ with generator $2^{336}$. It is unsuitable for real secrets.
- [x] [Fallback agreement](../native/research/mvba.hpp). Each dealer commits to polynomial coefficients with the pinned parent as its constant. A recipient checks its private values and signs one digest. A certificate requires $n'-t'$ distinct signatures. The first binary instance decides between a certified preferred slate and fallback. Expiry proposes fallback locally. The fallback runs validated binary instances per dealer, delays negative inputs until $t_{old}+1$ affirmative decisions and takes the first $t_{old}+1$ certified winners in roster order. Install only openings matching this common slate. This implements the multi-valued choice by common subset, using [Cachin et al., Algorithms 3–4](https://arxiv.org/abs/2005.08795) with symmetric quorums, a fixed first coin and threshold exponentiation in later rounds.
- [x] [Masked recovery](../native/research/masked_acss.hpp). A recipient signs a request bound to a certified dealing. Each helper sends the sum of its share and its block mask plus a partial distributed PRF evaluation and equality-of-discrete-logs proof. Interpolate $t'+1$ authenticated contributions, subtract the hash of the combined PRF value and verify the recovered point. An additional independent degree-$t'$ polynomial $R_j$ per recipient has a publicly verified zero at $j$. If the dealer committed to an inconsistent PRF mask, interpolate the independently blinded $s+R_j$ at $j$ and recheck the same opening. Never return an unchecked point. This explicit backup costs $n'(t'+1)$ extra group elements per dealer plus private evaluations. The table below excludes it.
- [ ] Verify end-to-end liveness and complexity. This research path uses explicit coefficients and per-dealer recovery. It does not inherit Hu's succinct proofs or communication bounds. Tests supply the certified common coin polynomial, independent reliable FIFO streams with retry and a single signer state per member. Distributed coin setup, durable anti-equivocation, certificate dissemination, fully batched repair and final vector certification across real machines remain open. No committee traffic is enabled on the radio.

Measured encoded offers in one replacement, excluding votes, NEWCOM, AUX, repair, D2b and radio framing. Each offer has 104 bytes of fields including one 66-byte scalar, 3,309 signature bytes and 32 bytes per tree level.

| Old and new size | Offers | Total offer bytes |
|---|---|---|
| 4 | 16 | 55,632 |
| 7 | 49 | 171,941 |
| 10 | 100 | 354,100 |

There are $nn'$ offers. Proof bytes grow logarithmically. A full multicast of individual AUX paths could add another logarithmic factor to cubic traffic. No end-to-end asymptotic or benchmark claim follows from these counts.

## B · Guardians, recovery and tracing

Require in-person verification of each device and the owner, a fresh ceremony identifier, owner authorization and device proof of possession. The roster rejects duplicate device keys. The pairing signatures bind the ceremony and both keys. There is no DHT admission. Multiple keys may belong to one person. Record and review independent custody out of band.

[Bottom-up code](../native/research/bottom_up.hpp) follows the algebra in [Hajra et al., Figures 3 and 4](https://opencryptology.org/2025/2089/versions/20260428T172000Z.pdf#page=13). With $m$ guardians and a $k$-of-$m$ policy, interpolate a degree-at-most-$m$ polynomial through the secret at zero and $m$ private device points. Publish $m+1-k$ auxiliary points. Any $k$ consistent guardian points suffice. The test derives two field coordinates by domain-separated HKDF from a generated device seed and roster digest. It creates no separate guardian files. Real device seeds must remain non-exportable. A reviewed hardware derivation and distributed setup are required before operational use.

For a reconstruction program with $f$ fixed hidden points, $1\le f<k$, supply $k-f$ additional points. Vary the final ordinate by a fresh nonzero $\delta$ at coordinate $x$. Let $\Delta$ be the observed change in the answer and $K$ the public and other probe coordinates. The normalized sample is

$$
z(x)=\frac{\delta}{\Delta}\prod_{a\in K}\frac{a}{a-x}
=\prod_{i\in I}\frac{x_i-x}{x_i}.
$$

The original bottom-up fixture enumerates registered subsets for at most 12 guardians and up to 64 observations. Accept a single consistent set only when $M>f+2e$ for an error budget $e$. Two different degree-$f$ candidates agree at at most $f$ distinct coordinates. Reject repeated probes, singular responses, excessive error or no unique candidate. This bounded search differs from the paper's general list decoder. The harness assumes known $f$ and a stable oracle. It has no publicly verifiable proof of non-imputability.

### Non-imputability and general policies

- [x] [NITBUSS](../native/research/nitbuss.hpp) follows [Hajra et al.](https://opencryptology.org/2025/2089/versions/20260428T172000Z.pdf). Pin the enrolled roster independently of the accuser. Each guardian signs its one-way image, index and public helper transcript. The tracer holds SHA-384 images of roster-bound coordinates. It interpolates the unknown normalized polynomial with Berlekamp–Welch unique decoding, factors it with Cantor–Zassenhaus, and verifies an ordered list of distinct index/preimage pairs. This fixture supports $1\le f<k$, at most ten roots and eight erroneous paired samples. It rejects singular probes. Full list decoding and adversarial oracle models remain open.
- [x] NISKR-style backup and recovery round-trip a disposable ML-DSA seed and check the restored public key. No production device seed may enter this code. Use a fresh roster ceremony for every backup. Openings reveal the coordinate and are reusable.
- [x] [Private enrollment](../native/research/private_enrollment.hpp). The guardian blinds its local input with a fresh scalar. It checks a DLEQ proof against a pinned server key, unblinds and finalizes locally using [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497.html) ristretto255-SHA512 OPRF mode. The additional DLEQ and Pedersen representation proofs are application transcripts. The guardian signs the enrollment. A new blind preserves the point and refreshes the public commitment. The owner-facing messages exclude the point.
- [x] [Collaborative tracing](../native/research/collaborative.hpp) adapts [Dey et al., Figures 3–4](https://opencryptology.org/2026/181.pdf). Shamir multiplications with degree reduction evaluate the secret polynomial at hidden coordinates and a separate degree-$k$ tracing polynomial at their one-way images. The board contains the tracing constant and signed credential hashes. Exactly $k$ collaborators supply openings to interpolate the tracing polynomial. Decode the stable oracle, find the roots and check the sorted evidence against the authenticated board without an owner tracing key. Recovery opens the secret constant only. Test bounds are $n\le12$, $0<f<k$, $f\le10$ hidden points and up to eight errors.
- [ ] The MPC scheduler simulates private channels and an honest majority in one process. A host inspecting that process can read every input. A distributed deployment needs active input consistency proofs linking the OPRF result, Pedersen opening and both MPC inputs. Trace evidence opens reusable coordinates, so retire the ceremony after disclosure. Public evidence proves knowledge of a registered preimage. It cannot establish historical misuse. The older centralized fixture remains a negative control.
- [x] GuardedRecovery signs a digest of an ordered conjunction of positive weighted clauses. Members are zero-based in the recovery policy. A clause with minimum 2 over two unit-weight family keys and one with minimum 1 over neighbor keys requires both groups. The independent anchor, overall threshold, time checks and unilateral veto still apply. These rules govern approval. They do not change the NITBUSS polynomial.
- [x] [Projection fixture](../native/research/projection.hpp) follows [Farràs and Guiot, Section 5.2, Figures 9–11](https://opencryptology.org/2025/1120/versions/20260428T172000Z.pdf#page=40). The paper is ePrint 2025/1120. [2025/1980](https://opencryptology.org/2025/1980) is a separate tracing paper. Monotone DNF defines the minimal sets. For each unauthorized set, find the smallest extension, add dummy parties and encode a randomly selected contributor's split identifier in additive shares. Project by level, supply padded pseudoshare queries and use bit majorities to obtain an index and private-verifier proof. This bounded adaptation uses two 64-bit words, a single randomly positioned secret arm, random padding and rejection of ambiguous markers. Tests enumerate all 31 nonempty sets for two of three family members plus a neighbor and a token.
- [ ] Scale beyond six parties, prove security for the precise encoding, support full-share boxes and compose tracing with non-imputable private enrollment. The projection fixture assumes a known coalition size and aims to identify one member. Its dealer knows the identifiers. It must not be used as evidence against a person.

**Exact-subset requirement.** Two different authorized subsets produce the same secret. Its bytes cannot distinguish them. A full threshold coalition can return the same answer without consuming any probe. The tracer can identify the fixed roots of a cooperating reconstruction program within the stated model. Signed conflicts prove contradictory key use. Neither result identifies every person who copied a share. PUFs, beam shaping and display protection cannot supply missing observations. A marked output would require a separate design that forces every decryption through an accountable device and resists mark removal. No such enforcement is claimed.

Guarded recovery separately requires verified guardian approvals, a distinct anchor signature, a valid SLH-DSA root transition, D2b notifications to the entire owner roster, and seven days of elapsed wall and steady time after enqueue. The root or any enrolled owner device can veto before application. A physical PUF-backed NFC or air-gapped anchor, authenticated delivery receipts, distributed veto ordering and universal enforcement across legacy peers remain open. The committee and tracing fixtures never override the gate. Existing identity recovery cannot unlock past message keys.

## C · Erasure-free transition boundary

[EpochRelease](../native/research/off_grid.hpp) binds the predecessor and successor, encrypted-share digest and fresh nonce. The attempt is consumed even on rejection. The provider must validate agreement, quantum one-shot authorization and the witness relation before atomically checking and advancing the external current tip and unwrapping to an enclave-only handle. Parallel attempts and restart rollback must be resolved by that external authority. A local flag cannot do this.

[Proactive Secret Sharing without Erasures](https://opencryptology.org/2026/1072) relies on one-shot signatures and post-quantum extractable witness encryption. No provider exists in this tree. Classical signatures, later hardware key destruction or a time delay cannot make an already copied plaintext share unreadable. A protected bus cannot undo an earlier disclosure. If the quantum prerequisites are unavailable the strict profile stops.

### Classical predicates and the hardware alternative

- [x] [Epoch security code](../native/research/epoch_security.hpp) checks a message bit against a preimage prefix and a supplied public circuit against the pinned image. [Shmueli and Zhandry, Theorems 3–4](https://arxiv.org/pdf/2507.12456) use permutable PRPs in a construction requiring subexponential iO and one-way functions plus LWE with a subexponential noise ratio. The separation yields classically binding, **non-collapse-binding** commitments. Replacing it with an ordinary collapse-binding commitment would change the construction.
- [x] Implement [equation 3.66](https://arxiv.org/pdf/2606.23612) over binary vectors. Check $\sigma+b_n+B(m+b_\ell)\in\mathrm{Im}(A)$ by elimination with shape, bit and independence checks. Matrices are private circuit internals. Publishing them would allow signatures to be fabricated. The fixture has no obfuscator. A noncopyable signing interface consumes one attempt even on failure.
- [x] Separate classical hardware policy. Bind a fresh challenge, both epochs and object digest. Require attested expected state, atomic compare-and-advance, a successor counter and a bound nonexportable handle. A test double rejects a racing stale request. No automatic downgrade from EpochRelease.
- [x] [Linux ESAPI backend](../native/research/tpm_ratchet.hpp) and [signed quote](../native/research/tpm_quote.hpp). The TPM generates a nonexportable AES-256 test key. It checks PCR 7, an eight-byte NV counter equality and the EncryptDecrypt2 command restriction in that order. There is no password route to the key. Pin the parent, NV index, attestation key, boot measurement, release authority and tip. Authenticate a fresh quote and release, stage the successor wrapped blob, increment the counter and extend dedicated PCR 15. Verify both the counter and PCR update barrier. Reject stale policy sessions and reloaded blobs. This is a TPM key-use drill. It supplies no messaging cipher mode.
- [ ] Qualify the hardware. Two TPM commands cannot give atomic revocation. A cached session presents a risk between increment and PCR extension, including after interruption. Quarantine ambiguous advances. Deployment needs exclusive control of the TPM, protected authorization, authenticated external state and recovery from interruption. Already copied plaintext, earlier exports, a compromised command path and TPM replacement are outside the guarantee. See the [bench guide](PHYSICAL_VALIDATION.md).
- [ ] Supply actual quantum state preparation, secure public circuits, extractable witness encryption and an attested rollback-resistant TEE with crash-safe key retirement. A signature verifies an authorization. It cannot certify destruction of a physical state or every earlier copy.

## D · Protected capture, memory and rendering

HardwareHAL requests fresh evidence bound to the D2b session, peer and nonce. A separately trusted verifier must validate measurement roots, revocation, freshness, device capabilities and the complete path. ProtectedSession rejects missing evidence or capabilities, checks health at use and destroys the session on failure. Only an opaque surface handle crosses the presentation boundary.

- Require on-die SRAM or photonic PUF derivation, boot entropy, controlled helper data, measured tamper response and zeroization. [SRAM PUFs](https://www.synopsys.com/articles/sram-puf-secure-silicon-fingerprint.html) and [photonic fingerprints](https://arxiv.org/abs/2611.26079) cannot by themselves certify irreversible destruction on every probe.
- Require hardware-encrypted RAM and confidential GPU surfaces, protected input, trusted composition and scanout, and an authenticated encrypted final link using HDCP 2.3 or a reviewed DisplayPort protection profile. Authenticate the panel controller. [GPU isolation](https://docs.nvidia.com/confidential-computing/virtual-machines/v1.0.0/threat-model) and display-link encryption cover different boundaries. Host-readable copies would break the chain before the panel.
- Require reviewed constant-time PQ implementations, randomized jitter, active 3D shielding and leakage evaluation on the actual target. [Physical leakage](https://pubmed.ncbi.nlm.nih.gov/42981314/) depends on the device. Noise and shielding cannot guarantee immunity.

The NVIDIA evidence profile requires production CC, separately protected host traffic, independently verified VRAM encryption and either an absent peer fabric or authenticated encrypted NVLink. Follow the [NVIDIA threat model](https://docs.nvidia.com/confidential-computing/bare-metal/dev/threat-model) and [PPCIE verifier](https://docs.nvidia.com/attestation/attestation-client-tools-ppcie-sdk-cpp/latest/ppcie_introduction.html). A GPU quote cannot substitute for protected composition, blocked capture or continuous output protection. Verify [HDCP 2.3 on DisplayPort](https://www.digital-cp.com/sites/default/files/specifications/HDCP%20on%20DisplayPort%20Specification%20Rev2_3.pdf) or HDCP 2.3 on HDMI and the authenticated sink separately. Abort if any path is unknown or revoked.

**Photon-to-eye gap.** In the target model the last trusted component is the panel controller. After emission a camera or observer can record the displayed light. Audio has a corresponding speaker-to-ear boundary. Current commodity endpoints also have earlier capture points. This specification does not move the actual security boundary by declaration.

## E · Off-grid physical links

See the [private LAN and off-grid guide](../deploy/preview/PRIVATE_LAN.md) for the routing table. A PhysicalLease binds a specific peer and session to an approved link, authenticated UV-C key handle, finite-key acceptance, and RF or optical requirements. A stale lease closes the protected session. No secret hopping key is exported. Driver assertions are test inputs until corroborated by hardware evidence. The separate Linux Meshtastic drill uses TransportHAL::MeshPort. It cannot mint a PhysicalLease. Strict optical and quantum hardware are still absent.

- [Self-curving THz links](https://www.nature.com/articles/s44172-024-00206-3), [Bessel beams](https://pmc.ncbi.nlm.nih.gov/articles/PMC13139571/) and [LWIR meta-optics](https://doi.org/10.1038/s41467-024-45904-w) motivate the optical requirements. Finite apertures, blockage and atmospheric loss constrain coverage. Water absorption cannot enforce a geographic access policy.
- [OAM signaling](https://dspace.mit.edu/entities/publication/9935c214-aec8-494d-84c0-4860b18d2995) is a physical diversity mechanism. Preserve end-to-end authentication and confidentiality against observers on and off axis.
- [NIST vapor-cell measurements](https://www.nist.gov/publications/effect-vapor-cell-geometry-rydberg-atom-based-radio-frequency-electric-field) show cell geometry affects the RF field. Require independently calibrated optical readout. No claim of zero scattering, undetectability or simultaneous DC-to-THz coverage is justified.
- The [2026 UV-C QKD study](https://pure.strath.ac.uk/ws/portalfiles/portal/343086231/Liu-etal-OQ-2026-UV-C-free-space-quantum-key-distribution.pdf) motivates daylight operation. Require an authenticated classical channel, detector characterization, a finite-key analysis, privacy amplification and an explicit session binding. Signal suppression does not imply zero background or security under all attacks. No QKD secret enters the existing D2b key schedule.

## F · Delegated computation

Use a local trusted BlindClient and an untrusted Remote. Bind a fresh job nonce, padded circuit commitment, session and security target. The client owns the quantum one-time pad, topology hiding and randomized trap layout. The remote receives only a blinded handle and random token. Require trap acceptance before unblinding inside the enclave. Destroy local job state on success, rejection or exception. A remote implementation must use the approved off-grid transport and authenticate routing separately. This remains a provider obligation.

The [classical-client UVCQC proposal](https://eprint.iacr.org/2025/734) and [noise-aware VBQC](https://arxiv.org/abs/2606.28139) have different client and soundness assumptions. A quantum pad alone cannot hide arbitrary topology. A failed trap must abort, while a passing test has a protocol-specific residual error probability. Loss or delay can prevent completion. No quantum protocol, inference service or mathematical soundness result ships here.

## Reproduce the software checks

For the complete Linux alpha configuration including libsodium, tpm2-tss and the emulator, use the [physical validation guide](PHYSICAL_VALIDATION.md#1-stage-the-software). The subset below requires no TPM packages.

Use a development machine with CMake 3.25+, OpenSSL 3.5+ and C++23. No physical equipment is required. The fixtures generate disposable identities.

```sh
cmake -S native -B build/grid -DBUILD_TESTING=ON -DSEALED_RESEARCH_MEDIA=ON -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF
cmake --build build/grid --target sealed-committee-test sealed-guardian-test sealed-off-grid-test
ctest --test-dir build/grid -R '^research-(committee-handoff|guardian-algebra|off-grid-contracts)$' --output-on-failure
```

The tests exercise two complete committee replacements, old-node dropout after voting, duplicate and reordered events, signed equivocation, changed keys, mixed epochs, oracle tracing, bounded corruption, D2b replay rejection and encrypted SFrame audio/video payloads. The board, verifier, proof provider, optics and quantum services are test doubles. Linux radio tests use a pseudoterminal, synthetic configuration replies and a paired in-memory channel. See the [radio guide](../deploy/preview/PRIVATE_LAN.md#meshtastic-veto-drill). No device call, live network, secret erasure or physical protection has been validated.

---

## Archived V1 architecture

The following text describes the retired Python implementation. It is retained for historical context only.

## Components

```
Client device
├── ui/ (HTML/CSS/JS pywebview) — display, file pickers, WebRTC audio mesh
└── Python (client_gui.py, protocol.py, keyfile.py, netconfig.py)
        │ HTTPS/WSS
        ▼
Relay (server.py + database.py SQLite + xftp.py)
        │
Caddy TLS (deploy/)  +  optional coturn STUN/TURN
```

## Trust boundaries

| Component | Trust |
|---|---|
| Python client | Trusted endpoint; holds private keys; performs all crypto |
| WebView JS | Untrusted for crypto; no private keys as protocol objects; no direct relay I/O |
| Relay | Untrusted for confidentiality/integrity of plaintext; verifies signatures; stores ciphertext |
| TURN | May forward DTLS ciphertext; must not receive media keys |
| Local keyfile / blobs | Device + passphrase trust |

## What the relay can observe

Usernames, public key material, identity signatures, sender/recipient pairs, timestamps, envelope sizes, connection timing, online presence, XFTP opaque chunk traffic and quotas, authenticated ICE credential issuance. **Not** private keys, plaintext messages, unwrapped AES/file keys, or decrypted media (by design).

Group membership is client-side; fan-out of N 1:1 envelopes can still leak cardinality via traffic analysis.

## Message construction (current classical)

1. Random AES-256 key → AES-GCM encrypt inner JSON.
2. Wrap AES key with recipient scheme (GUI: RSA-OAEP).
3. RSA-PKCS1v1.5 sign canonical transcript (encrypt-then-sign).
4. Relay verifies signature + freshness/nonce before queueing.

## Limits (from `protocol.py` / `server.py` / `xftp.py`)

| Limit | Value |
|---|---|
| Text | 16 KiB |
| In-chat file | 32 MiB |
| XFTP | 4 GiB, TTL 48 h, 8 GiB/user, 16 GiB store |
| Group members | ≤32 |
| Call mesh | ≤6 |
| Auth window | 300 s |
| Auth signature (b64) | ≤8192 (admits ML-DSA-65 ≈4412) |
| Identity bundle JSON | ≤32768 (measured PQ ≈8.7 KiB) |
| Envelope JSON | `protocol.MAX_ENVELOPE_BYTES` (~62 MiB; file path) |
| JSON POST body (app) | `server.MAX_JSON_REQUEST_BYTES` = envelope + 64 KiB wrapper |

### Request-body bounding (honest layering)

| Layer | What is enforced | What is not |
|---|---|---|
| Reverse proxy | Operator-configured (`client_max_body_size`, etc.) if deployed | Not configured by this repo’s default `run_relay()` |
| ASGI / uvicorn | WebSocket frame cap via `ws_max_size=WS_MAX_BYTES` | No HTTP max-body setting in `uvicorn.run(...)` |
| App JSON parser | `_read_body_capped` on strict-JSON routes: Content-Length reject + stream cap → 413; then `strict_json_loads` | Does **not** prevent the proxy/ASGI from accepting the TCP connection or buffering before the app reads |
| App XFTP PUT | `_xftp_limited_body` streams with `xftp.MAX_CHUNK_WIRE` | Same ASGI caveat |
| Post-parse | Envelope / identity field size checks | N/A |

Do not claim “early framework allocation prevention” for HTTP JSON: the application bound is after the ASGI server has handed the request to the route.

## Data-flow index

Detailed sequences for registration, lookup, DM, inbox, groups, attachments, XFTP, WS auth, voice, keyfile, and recovery are recorded in the M00 audit (session notes) and summarized in `THREAT_MODEL.md` (verify against code when conflicting).
