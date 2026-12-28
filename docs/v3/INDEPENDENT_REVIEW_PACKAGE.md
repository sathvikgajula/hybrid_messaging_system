# Sealed V3 — Independent Cryptographic & Systems Security Review Package

This self-contained package equips an independent cryptographer and systems security auditor to evaluate Sealed V3 end-to-end before authorizing production activation of **Gate D (`sealed.v3.d2b.v1`)**, **Gate G (PQ MLS)**, **Media (`sealed-media-call`)**, or a controlled-network release.

---

## 1. Security Claims & Explicit Non-Claims

### Claims Under Audit
1. **Pure-PQ asymmetric cryptography everywhere in Sealed-controlled layers:** `ML-KEM-768` (FIPS 203), `ML-DSA-65` (FIPS 204), `SLH-DSA-SHAKE-192s` (FIPS 205), `AES-256-GCM`, `HKDF-SHA-384`, `HMAC-SHA-384`, `Argon2id`. Zero classical or hybrid fallback.
2. **Direct-session D2b (`sealed.v3.d2b.v1`) satisfies P1–P7:**
   - **P1/P2:** Pure-PQ mutual authentication & confidentiality.
   - **P3:** Asynchronous 0-RTT first contact via signed SPK + consumable OPK bundles (`SLPK1`).
   - **P4/P5:** Forward secrecy & continuous `ML-KEM-768` post-compromise security across alternating ratchet turns.
   - **P6/P7:** Symmetric-only ordinary direct messages (`SLD2M`, 86 B framing overhead, **zero** public signatures) and symmetric `HMAC-SHA-384` delivery ACKs (`SLD2A`, 103 B) preserving ordinary-message authorship non-transferability.
3. **Encrypted local storage & device authority isolation:** SQLCipher v7 separate active/history DBs, SLWK v2 authenticated `Argon2id` (`>= 64 MiB, t=3, p=4`), PoP-bound `SLRQ1` → root-signed `SLCR1` linking, two-step `SLRT1` → `SLCR1` rotation, root-signed `SLRV1` revocation, zero root-seed export to linked devices, zero secret-key export across mobile C ABI.
4. **Hardened persistence & 4-role PQ TUF updates:** Symlink/reparse-safe `fs_atomic.hpp`, threshold `t`-of-`n` offline `SLH-DSA` Root (`SLUR2`) delegating 3 distinct `ML-DSA-65` roles (`SLUM2`, `SLUN2`, `SLUT2`) with anti-equivocation SHA-384 pinning (`SLUS2`).
5. **Bounded-memory 4 GiB files & transactional mailbox:** Tink `AES256_GCM_HKDF_1MB` + O(1)-memory striped 3-of-5 Reed-Solomon, single-pass `"STNR"` TOCTOU-free helper digest, SQLite WAL mailbox schema v2 with commitment-only capabilities and ML-DSA receipts (`SLSR1`).

### Explicit Non-Claims (Do Not Audit As Satisfied)
- **P8 (Handshake-participation deniability):** Explicitly scoped out by Owner decision selecting D2b; signed `SLD2I` handshake transcripts may provide transferable evidence of session setup participation.
- **Computational proof / machine-checked C++ equivalence:** ProVerif 2.05 proves Dolev-Yao symbolic properties of the abstract models (**27/27 assertions across 7 models** including `guarded_recovery_veto.pv`, weakened negative-control `guarded_recovery_veto_weak.pv`, and `committee_epoch_separation.pv`), and Tamarin 1.12.0 + Maude 3.5.1 verifies **7 stateful models (39 lemmas including 2 expected negative-control falsifications + `CheckerVeto.spthy`)**; QROM computational security proofs and C++-to-model equivalence require expert human review.
- **Offline disk-image rollback defense:** Atomic disk persistence (`fs_atomic` / SQLCipher WAL / `SLUS2` / `SCAH1`) provides crash durability; defeating full disk-image rewind requires an independent external freshness witness floor (`verify_external_freshness_floor` / `BootCheck`), not local disk state alone.
- **Permissionless anonymity & `SOVS2` operational ZK:** `AdmissionPolicy.permissionless` remains `false`; Winterfell 0.13.1 STARK (`native/research/pq_zk_admission/`) is an isolated computational-integrity PoC (NOT formally blinded ZK); `ClosedOperationalProofVerifier` and `EnrollmentBinding::allow_unproven_oprf_to_vss_link=false` stay fail-closed.
- **FIPS 140-3 module validation & OS vendor signing:** Using FIPS 203/204/205 algorithms in OpenSSL 3.5+ does not constitute FIPS 140-3 module certification; OS app stores still rely on classical vendor root CAs.
- **Release Scope Separation (Phase 1):** Essential core product targets (`sealed-cli`, `sealed-desktop`, `sealed-mobile`, `sealed-authority-node`, `sealed-witness-node`, `sealed-mailbox-node`) depend exclusively on standardized pure-PQ core libraries (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHAKE-192s`, `AES-256-GCM`, `HKDF-SHA-384`, `HMAC-SHA-384`, `Argon2id`, `SQLCipher`, `nghttp2/3`) with optional sparse LoRa control and qualified TPM 2.0 extensions; predictors, workspace MPC, quantum OSS/WE/VBQC, exotic RF/optical/QKD, and confidential display research remain isolated under `native/research/` and excluded from product binaries.

---

## 2. Primary Audit Map (Exact Files & Review Checkpoints)

| Area | Authoritative Spec / Model | Source Files to Audit | Automated Verification |
|---|---|---|---|
| **EVP Crypto Provider** | `native/README.md` | `native/include/sealed/crypto.hpp`, `native/src/crypto.cpp` | `native-primitives`, `provider-refusal`, `native-profile-wire` |
| **Direct Session D2b** | `docs/v3/D2B_PROTOCOL_SPEC.md`, `docs/v3/FORMAL_VERIFICATION_LOG.md`, `native/research/formal/gate_d_d2b*.pv`, `gate_d_d2b.spthy` | `native/include/sealed/direct_session.hpp`, `native/src/direct_session.cpp` | `formal-verification-proverif` (18/18), `direct-session-e2e` (30/30), `sealed-direct-session-fuzz` (50k) |
| **Vault v7 & Client Integration** | `native/VAULT.md`, `native/CLIENT.md` | `native/src/vault.cpp`, `native/src/client.cpp`, `native/src/platform.cpp`, `native/src/recovery.cpp` | `vault-restarts`, `platform-vaults`, `shared-client-core`, `direct-messaging-client-e2e`, `identity-recovery-freshness` (27/27) |
| **Atomic FS & 4-Role PQ TUF** | `docs/v2/RELEASE_GATE.md` | `native/include/sealed/fs_atomic.hpp`, `native/include/sealed/update_manifest.hpp`, `native/src/update_manifest.cpp` | `release-update-manifest-verify` (15/15), `sealed-update-manifest-fuzz` (50k) |
| **Directory, 3-of-4 Witnesses & Transport** | `docs/v2/TRANSPORT_GATE.md`, `docs/v2/ADMISSION_GATE.md` | `native/src/network.cpp`, `transport.cpp`, `quic.cpp`, `http2.cpp`, `http3.cpp`, `mailbox.cpp`, `services.cpp` | `controlled-network`, `pure-pq-transport`, `transport-wan-fault-emulation`, `mailbox-harness`, `mailbox-restarts`, `controlled-network-services`, `sealed-network-fuzz` (50k) |
| **Streaming Files & 3-of-5 RS** | `docs/v2/FILES_GATE.md` | `native/src/streaming_files.cpp`, `native/research/tink_helper/` | `streaming-files-engine`, `controlled-network-soak-smoke`, `sealed-files-4gib-soak`, `sealed-network-4gib-soak` |
| **Mobile FFI & Shells** | `native/mobile/README.md` | `native/mobile/include/sealed_mobile_abi.h`, `native/mobile/src/mobile_abi.cpp`, `native/mobile/ios/`, `native/mobile/android/` | `mobile-abi`, `ios-mobile-build` (17/17 + Xcode Sim), `android-apk-build` (17 MiB APK) |
| **Isolated Research (Off by Default)** | `docs/v2/GROUP_GATE.md`, `MEDIA_GATE.md`, `ZK_STARK_RESEARCH.md`, `PRIVATE_CONTACT_DISCOVERY.md` | `native/research/openmls/`, `native/src/media.cpp`, `media_call.cpp`, `native/research/pq_zk_admission/` | `research-mls-*`, `research-media-sframe`, `research-media-pq-call`, `research-media-sfu-relay`, `cargo run --release` |

---

## 3. Reproducible Auditor Verification Commands (Zero Python)

```bash
# 1. Verify zero tracked Python files in repository
git ls-files '*.py'

# 2. Reproduce ProVerif 2.05 (27/27 assertions, 7 models) and Tamarin 1.12.0 (7 models, 39 lemmas)
bash native/tools/verify_proverif.sh
bash native/tools/verify_tamarin.sh
tamarin-prover +RTS -N2 -RTS --prove native/research/CheckerVeto.spthy

# 2b. Reproduce offline blackout acceptance (45 checks) and 11-codec fuzz regression (Release + ASan/UBSan)
ctest --test-dir build/audit --output-on-failure -V -R '^(blackout-independence-acceptance|codec-fuzz-regression)$'
# Require verified packet drops on isolated Linux loopback. The private veth link is separate.
sudo bash deploy/controlled/netns_blackout_check.sh --require-loss build/audit

# 3. Build native product + research media + tests (macOS/Linux)
cmake -S native -B build/audit -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3 \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" \
  -DSEALED_DESKTOP=ON -DSEALED_RESEARCH_MEDIA=ON
cmake --build build/audit --parallel 4
ctest --test-dir build/audit --output-on-failure --no-tests=error

# 4. Run Clang ASan/UBSan + 4x50,000 libFuzzer suite (Linux or Homebrew LLVM)
CC=clang CXX=clang++ cmake -S native -B build/audit-san -DCMAKE_BUILD_TYPE=Debug \
  -DSEALED_FUZZ_FRAMING=ON -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" \
  -DSEALED_RESEARCH_MEDIA=ON \
  '-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer' \
  '-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined'
cmake --build build/audit-san --parallel 4
ctest --test-dir build/audit-san --output-on-failure --no-tests=error
build/audit-san/sealed-framing-fuzz -runs=50000 -max_len=8192 -seed=9420
build/audit-san/sealed-network-fuzz -runs=50000 -max_len=16384 -seed=9420
build/audit-san/sealed-direct-session-fuzz -runs=50000 -max_len=16384 -seed=9420
build/audit-san/sealed-update-manifest-fuzz -runs=50000 -max_len=16384 -seed=9420

# 5. Verify CycloneDX 1.5 SBOM & zero prohibited copyleft in product targets
build/audit/sealed-sbom-gen --repo-root "$PWD" --output build/audit/sbom.json \
  --build-dir "$PWD/build/audit" --verify

# 6. Verify isolated Winterfell 0.13.1 PQ STARK admission PoC (6 adversarial checks)
cargo run --manifest-path native/research/pq_zk_admission/Cargo.toml --release --locked -- --samples 10

# 7. Verify zero-Python controlled pure-PQ multi-host cluster provisioning
bash deploy/controlled/provision_cluster.sh build/audit-cluster
```

---

## 4. Specific Questions for External Reviewers

1. **D2b Key Schedule & Transcript Binding (`docs/v3/D2B_PROTOCOL_SPEC.md`, `direct_session.cpp`):** Confirm whether binding `(initiator_account_id, initiator_device_id, responder_account_id, responder_device_id, initiator_device_vk, responder_device_vk, spk_id, opk_id, ct_spk, ct_opk, init_ratchet_ek)` into `SLD2I` ML-DSA signature + `SHA-384` transcript hash + responder `HMAC-SHA-384` key confirmation prevents unknown-key-share, KCI, reflection, and cross-session replay under a computational IND-CCA2 + EUF-CMA + PRF model.
2. **D2b Ordinary-Message Deniability Boundary:** Confirm that neither `SLD2M`, `SLD2A`, SQLCipher v7 `d2b_messages`, nor mailbox receipts (`SLSR1`) introduce transferable cryptographic proof of message authorship.
3. **Simultaneous Initiation & Crash Consistency:** Audit deterministic tie-breaking (`initiator_device_id < responder_device_id`) and single-transaction SQLCipher v7 persistence (`store_d2b_session_atomic`) for edge cases across crash/reopen and out-of-order skipped-key eviction (`<= 256/chain`, `<= 1024/session`).
4. **4-Role PQ TUF Verifier (`update_manifest.cpp`):** Audit dual old+new threshold root rotation (`N -> N+1`), equal-version SHA-384 pinning, and TOCTOU-safe staging (`verify_and_stage_release_file`).
5. **Media SFrame Key Separation (`media_call.cpp`):** Confirm directional `HKDF-SHA-384` key separation (`audio_c2s`, `audio_s2c`, `video_c2s`, `video_s2c`) and epoch rekeying (`Epoch 1 -> Epoch 2`) exclude removed participants and prevent nonce reuse.
