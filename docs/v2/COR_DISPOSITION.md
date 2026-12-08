# Historical COR disposition (accountable status)

Reviewed 2026-12-07 against main. V2 successors do **not** auto-close COR issues. Disposition codes: **Open** (acceptance unmet), **Partial** (V1 and/or V2 evidence exists; gaps remain), **Blocked** (external/review dependency), **Supersede-propose** (architecture changes acceptance; needs owner approval before closing).

| Issue | Title theme | Disposition | Evidence / gap |
|---|---|---|---|
| #37 | Delivery / replay / ACK | Partial | V1 durable paths; V2 SQLCipher vault handoff + transactional SQLite WAL mailbox with ML-DSA receipts & final-budget exact retry (PR #107). Full messaging session lifecycle pending Gates D/G. |
| #38 | Identity rotation | Partial | V1 rotation tests; V2 encrypted SQLCipher schema v4 ML-DSA root/device credentials, expiring `SLNK2` offers, device rotation & revocation (PR #111). Operational directory sync open (#72). |
| #39 | RSA migration | Supersede-propose | V2 SLWK v2 `backup.wrap` + crash-recoverable 3-phase offline history import with atomic fresh-trust reset (PR #106); no ratchet export. Needs owner supersession before close. |
| #40 | CLI clients | Partial | V2 shared core + interactive Qt 6 desktop + CLI parity (PRs #106/#111). Cross-client messaging soak blocked on Gates D/G. |
| #42 | Encrypted storage | Partial | V2 SQLCipher vault + SLWK v2 Argon2id wrap (PR #106) + encrypted streaming partials (PR #110) + SwiftPM/JNI mobile ABI (PR #111). Physical mobile hardware restore/battery open. |
| #43 | Groups | Blocked | Gate G / OpenMLS draft-08 research trial only (#74). |
| #44 | Attachments / 4 GiB | Partial | `sealed-streaming-files` Tink `AES256_GCM_HKDF_1MB` + striped 3-of-5 RS + genuine 4 GiB local soak via pipe-isolated `tink-cc` v2.4.0 (PR #110); CI Tink pin & live relay soak open (#77). |
| #45 | Forward secrecy | Blocked | Gate D (#73). |
| #46 | PCS | Blocked | Gate D (#73). |
| #47 | PQ media | Partial | Hardened SFrame research harness (PR #112); `cisco/sframe` pin & PQ call keys blocked on Gates D/G (#80). |
| #48 | Hybrid TLS | Partial | Pure-PQ TLS + multi-stream TCP H2 (`nghttp2`) + multi-stream UDP H3 (`nghttp3` + OpenSSL QUIC with address validation, PRs #105/#108); WAN soak/interop open (#75). |
| #49 | E2E benchmarks | Partial | Native system benchmark CSV (`v2-14-system-macos-arm64.csv`) + 4 GiB soak recorded; WAN/messaging E2E soak open. |
| #50 | Capacity | Partial | SQLite WAL mailbox quotas/concurrency + Vault 1k/10k + 4 GiB RSS; multi-tenant WAN capacity matrix open. |
| #51 | Review / fuzzing | Partial | Framing + network wire libFuzzer + ASan/UBSan + crash/concurrency suites; external independent security review open. |
| #52 | Packaging | Partial | Dependency-derived CycloneDX 1.5 SBOM (`generate_sbom.py`) + SwiftPM/JNI mobile bridges; signed cross-platform installers & PQ update chain open. |
| #53 | Release readiness | Open | Mandatory Gates D/G, permissionless admission, independent review, and owner approval remain unmet. |
