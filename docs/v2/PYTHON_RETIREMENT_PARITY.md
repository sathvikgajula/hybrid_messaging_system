# Python Retirement & Security Test Parity Audit (V2.1 P01)

**Immutable V1 archival baseline tag:** [`archive/v1-python-baseline`](https://github.com/sathvikgajula/hybrid_messaging_system/tree/archive/v1-python-baseline) at commit `2aed3d5170a63a21445666f528d7fee2fc51d50c` (verified 4/4 green CI run `48080421703`, including the final 300 passed + 6 subtests V1 Python `pytest` run).

This document records the security-invariant parity audit performed prior to removing all active Python source code, tests, dependencies, WebView UI, and PyInstaller scripts from `main`. No security invariant was silently dropped.

---

## 1. Native-Adjacent Tooling & Harness Replacements (Zero Python)

| Retired Python File | Zero-Python Native Replacement | Verified Parity |
|---|---|---|
| `native/tools/sqlcipher_amalgamation.py` | `native/tools/sqlcipher_amalgamation.sh` | Verifies exact SHA-256 `d8f55dc37dcb76d23f0ee68c279a34929e152e3593cf61f01333c08478c0e5a2` of SQLCipher 4.21.0 tarball, builds `sqlite3.c` via `--disable-tcl`. |
| `native/tools/generate_sbom.py`, `native/tools/sbom_stub.py` | `native/tools/sbom_gen.cpp` (`sealed-sbom-gen`) | Cross-platform C++23 CycloneDX 1.5 SBOM generator using `sealed-crypto` SHA-256; parses `.github/workflows/test.yml`, `tink_helper/CMakeLists.txt`, `openmls/Cargo.lock`, `CMakeCache.txt`; enforces zero AGPL/GPL in product targets (`sbom-generator-verify` CTest). |
| `native/tests/vault_restarts.py` | `native/tests/vault_restarts_test.cpp` (`vault-restarts` CTest) | Ports all 9 crash-boundary, SQLCipher page/WAL opacity (`sqlite3_open_v2` negative check + plaintext marker scan), schema migration, symlink/bit-flip refusal, 3-process writer race, one-time slot claim, 3-phase crash-recoverable import, and identity link/rotation crash/race tests verbatim. |
| `native/tests/mailbox_restarts.py` | `native/tests/mailbox_restarts_test.cpp` (`mailbox-restarts` CTest) | Ports all 4 crash-boundary (`after-stage-db`, `after-stage-file`, `after-publish-file`, `after-delete-mark`), final-budget exact retry, 4-process GET budget race, 4-process PUT quota isolation race, and cross-process revocation tests verbatim. |
| `native/tests/interop.py`, `native/tests/oracle-requirements.txt` | `native/tests/profile_wire_test.cpp` (`native-profile-wire` CTest) + `crypto_test.cpp` | Exercises bidirectional `sealed-profile-fixture` binary pipe framing, embedded-NUL ML-DSA-65 context/message/zeroed-sig refusal, short/trailing byte refusal, and authoritative NIST ACVP FIPS 203/204 KATs + provider refusal (`provider-refusal`). Note: Python `cryptography` wrapped OpenSSL, not an independent lattice algorithm. |
| `native/bench/vault_compare.py`, `native/research/openmls/measure.py` | Native C++ benchmark executables (`sealed-system-bench`, `sealed-mailbox-capacity-bench`, `sealed-mls-durable-test`, `sealed-media-relay-test`, `sealed-privacy-routing-bench`, `sealed-network-4gib-soak`) | Historical raw CSV evidence (`v2-02-warm.csv`, `v2-06-groups.csv`) preserved intact under `native/bench/`; active benchmarks emit CSV directly from C++. |

---

## 2. Transitive Build Dependency Audit (Honest Accounting)

- **Product runtime (`sealed-cli`, `sealed-desktop`, `sealed-authority-node`, `sealed-witness-node`, `sealed-mailbox-node`, `sealed-mobile`):** **Zero Python** (enforced on every CI run by `packaging-install-audit` via `otool -L` / `ldd`).
- **Product CMake build & test (`python-free-product-verify` CI job):** **Zero Python** — enforced by prepending failing `python`/`python3` stubs to `PATH` during SQLCipher amalgamation, CMake configure, C++23 compile, CTest execution, SBOM generation, and install audit.
- **Transitive third-party source build tools (when building dependencies from source on cache miss):**
  - OpenSSL 3.5.10 source build uses **Perl** (`perl Configure`), not Python.
  - SQLCipher 4.21.0 amalgamation uses POSIX **`sh`**, **`tar`**, **`make`**, **`awk`**, and the C compiler (`--disable-tcl`, zero Python).
  - `libnghttp2`, `libnghttp3`, Qt 6, SwiftPM, and Cargo/Rust use zero Python.

---

## 3. Legacy V1 Python Test Suite Parity Mapping (All 38 Modules)

Every security-relevant invariant from the archived `tests/test_*.py` suite is accounted for below:

| V1 Python Test Module(s) | Tested Security Invariant | Native V2 Equivalent / Obsolete Rationale |
|---|---|---|
| `test_crypto_backend.py` | ML-KEM-768 / ML-DSA-65 / AES-256-GCM / HKDF lengths, KATs, implicit rejection, tamper rejection, context binding | **Ported:** `native-primitives`, `provider-refusal`, `provider-inventory`, `native-profile-wire`, `optional-argon`, `optional-siv`. |
| `test_protocol.py`, `test_pq_envelope.py`, `test_pq_adversarial.py`, `test_fuzz.py`, `test_relay_bounds.py` | Strict length/size bounds before crypto, canonical parsing, trailing-byte rejection, duplicate/unknown critical field refusal, malformed input fuzzing | **Ported:** `bounded-framing`, `sealed-framing-fuzz` (50k runs), `sealed-network-fuzz` (50k runs, 5 decoders), `mailbox-harness`, `controlled-network`. |
| `test_educational_isolation.py`, `test_cor_08_pq_cutover.py`, `test_cor_offline_and_suite.py` | Fail-closed refusal of classical RSA/ElGamal/Rabin/hybrid downgrade paths | **Superseded & strengthened:** V2 has **zero** classical RSA/ElGamal/Rabin code; `pure-pq-transport` explicitly refuses classical and hybrid (`X25519MLKEM768`) TLS groups and unapproved ciphersuites. |
| `test_pq_identity.py`, `test_pq_auth.py`, `test_cor_05_pq_rotation.py` | Signed device/account identity binding, authenticated key rotation, revocation, anti-replay auth, outbox preservation across rotation | **Ported & strengthened:** `shared-client-core`, `vault-restarts` (`test_identity_link_and_rotation_crash_and_race_boundaries`), `research-device-credential`, `cli-passphrase-smoke` (`SLRQ1`→`SLCR1`, `SLRT1`, `SLRV1`, zero self-signed rotation). |
| `test_cor_durable_ack.py`, `test_cor_outbox_durability.py`, `test_cor_gate_persist_send.py`, `test_cor_inline_outbox_budget.py`, `test_cor_premerge_delivery.py`, `test_cor_persist_session.py`, `test_cor_confirm_key.py` | Persist-before-send, ACK only after durable commit, exact persisted ciphertext retry across crashes, bounded outbox quotas, no silent eviction, one-time slot consumption | **Ported:** `vault-restarts` (all 9 crash/race scenarios), `mailbox-harness`, `mailbox-restarts`, `shared-client-core`. (Direct-session ratchet remains gated on Gate D.) |
| `test_pq_relay.py`, `test_cor_rate_limit.py`, `test_cor_cli_live_relay.py`, `test_cor_cli_pq.py`, `test_pq_client.py`, `test_cor_integration_checkpoint.py` | Relay quota enforcement, capability scoping/revocation, CLI end-to-end persistence and loopback daemon health/RPCs | **Ported:** `mailbox-harness`, `mailbox-restarts`, `controlled-e2e-mailbox-rpc` (H2/H3), `controlled-network-services` (10-process daemons), `cli-passphrase-smoke`, `desktop-offscreen-smoke`. (V1 HTTP/WebSocket live chat is obsolete; V2 messaging awaits Gates D/G.) |
| `test_cor_migrate_pq.py`, `test_cor_migrate_recover.py`, `test_cor16_recovery_hooks.py` | Crash-safe offline recovery, encrypted backups, fresh-trust reset without leaking active ratchets | **Ported (V2 architecture):** `platform-vaults` (SLWK v2 Argon2id), `vault-restarts` (`test_import_fresh_trust_crash_boundaries` 3-phase crash recovery), `shared-client-core`. (V1 RSA-to-PQ online JSON keyfile migration is obsolete per V2 non-migration rule.) |
| `test_cor_xftp.py`, `test_cor_xftp_atomic_progress.py`, `test_cor_xftp_nonce.py`, `test_cor_xftp_persist_resume.py`, `test_cor_11_download_resume.py`, `test_cor_11_p0_upload_relay_publication.py`, `test_cor_11_relay_process_crash.py`, `test_cor_blob_key_stability.py`, `test_pq_xftp_offer.py` | Streaming AEAD nonce uniqueness, persist-before-upload, HMAC checkpoints, encrypted-only partial downloads, atomic `NoClobber` publication, crash-resume on uploader/downloader/relay, 4 GiB transfer | **Ported & strengthened:** `streaming-files-engine` (Tink `AES256_GCM_HKDF_1MB` + striped 3-of-5 RS + `"STNR"` TOCTOU closure + `_Exit(71)` crash tests + `NoClobber`), `controlled-network-soak-smoke`, `sealed-network-4gib-soak` (5-node 4 GiB `SIGKILL` soak). |
| `test_cor_group_epoch.py` | Group epoch progression, removal exclusion, offline catch-up | **Superseded by Gate G research:** `research-mls-exact-suite`, `research-mls-fork`, `research-mls-durable-adapter` (OpenMLS `0x0021` replacing V1 pairwise fan-out; Gate G remains open). |

---

## 4. Removed Legacy Files

All files listed in `docs/v2/V2_1_STATE_AUDIT.md` Section 3 (26 V1 Python app/crypto modules, 39 V1 pytest modules, 32 V1 WebView/Docker/PyInstaller/deploy/staging scripts, and 9 native-adjacent Python helper scripts) have been removed from active `main` and remain permanently accessible via:

```bash
git checkout archive/v1-python-baseline
```
