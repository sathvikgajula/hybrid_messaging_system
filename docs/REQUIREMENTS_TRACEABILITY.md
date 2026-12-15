# Requirements traceability (corrective)

## Final consolidation & Milestone 17 retirement, 2026-12-15

| Objective | Artifact / CTest | Evidence boundary |
|---|---|---|
| Legacy V1 Milestone 17 retirement & criterion transfer | `docs/LEGACY_RETIREMENT.md`, GitHub `#72`–`#82` | All 16 legacy COR issues (`#37`–`#40`, `#42`–`#53`) closed (`not planned`) with explicit criterion comments posted on `#72`–`#82`; Milestone 17 closed; supersession is NOT proof of completion. |
| Outbox crash-consistency, OS lock, quotas, symlink refusal & keyed HMAC-SHA-384 (`SPWO2`) | `native/include/sealed/outbox_codec.hpp`, `codec-fuzz-regression`, `blackout-independence-acceptance` | 11/11 codecs (`SCAM1`, `PairingUri`, `RREC1`, `SGN2+SGR2`, `SWK1`, `CPCH1`, `CPKE1`, `RAK1`, `SOVS2`, `SPWO1`, `SPWO2`, 16,500+ mutations) + crash/lock/quota/symlink/HMAC matrix verified identically in Release & Clang ASan/UBSan. |
| Air-gapped Linux network-namespace blackout qualification | `deploy/controlled/netns_blackout_check.sh` | Zero-Python `ip netns` + `tc netem` + `ss` route/socket audit script (syntax-verified on macOS; requires Linux host/VM with `CAP_NET_ADMIN` to execute). |

## Post-PR #151 blackout & fuzzing hardening, 2026-12-15

| Objective | CTest | Evidence boundary |
|---|---|---|
| Zero-public-internet blackout messaging, crash-safe outbox & SFrame A/V | `blackout-independence-acceptance` | 45/45 checks on real loopback `sealed-mailbox-node` with pinned ML-DSA-65 SPKI, 2× `SIGKILL` WAL recovery, `PendingWireOutbox` (`SPWO1`), 3-of-5 RS attachments, raw relay plaintext scan, rollback rejection, and SFrame rekey. Single-host loopback; physical two-host & mobile background limits remain open. |
| Multi-codec boundary & mutation fuzzing | `codec-fuzz-regression` | 10 codecs (`SCAM1`, `PairingUri`, `RREC1`, `SGN2+SGR2`, `SWK1`, `CPCH1`, `CPKE1`, `RAK1`, `SOVS2`, `SPWO1`), 15,000+ deterministic mutations under Release & Clang ASan/UBSan (0 findings). |
| Formal verification & offline STARK baseline | `verify_proverif.sh`, `verify_tamarin.sh`, `CheckerVeto.spthy`, `pq_zk_admission` | ProVerif 2.05 (27/27), Tamarin 1.12.0 + Maude 3.5.1 (7 models, 39 lemmas + `bounds.cpp`), Winterfell 0.13.1 offline (`12,582 B`, `5.65 ms` prove / `0.16 ms` verify; computational integrity only, NOT blinded ZK for `SOVS2`). |

## PR #151 follow-up, 2026-12-15

| Objective | CTest | Evidence boundary |
|---|---|---|
| Portable vectors and migration checks | `standards-kat-verification`, `crypto-agility-migration` | Selected ACVP cases and lifecycle fixtures. Verify actual MSVC and GNU builds in CI. |
| Preview evaluation | `research-predictor-bench`, `research-workspace-p1` | Rank, covariance, collapse, shifts, invalid inputs, scoring and paired synthetic replay. No live inference or OS isolation claim. |
| MPC payload model | `research-workspace-mpc` | Fixed-width field and group encodings, 131 openings per tested update. No packet capture or distributed preprocessing. |

## Off-grid research, 2026-12-14

| Module | Source under native/research | CTest | Unmet acceptance requirement |
|---|---|---|---|
| A | committee.hpp, optimistic.hpp, commitment.hpp, new_commitments.hpp, masked_acss.hpp, mvba.hpp, dkg.hpp, committee_state.hpp, committee_node.cpp | research-committee-handoff, research-guardian-algebra, research-mvba-recovery, research-committee-multiprocess | Multi-host physical deployment, succinct transparent/PQ polynomial commitments, independent review |
| B | bottom_up.hpp, nitbuss.hpp, projection.hpp, private_enrollment.hpp, collaborative.hpp, access_structure.hpp, cts_malicious.hpp, guarded_recovery.hpp | research-guardian-algebra, research-private-cts, research-general-access-lsss, research-malicious-cts, identity-recovery-freshness | Post-quantum OPRF/VSS replacement (B4), full list decoding & adaptive oracle model, independent review |
| C | epoch_security.hpp, off_grid.hpp, tpm_ratchet.hpp, tpm_quote.hpp, tpm_drill.hpp, tpm_bench.cpp, ratchet_journal.hpp, quantum_erasure.hpp | research-off-grid-contracts, research-ratchet-quantum, research-tpm-ratchet (emulator) | Physical TPM 2.0 bench qualification, practical quantum one-shot hardware, iO & extractable witness encryption |
| D | off_grid.hpp, endpoint_hal.hpp | research-off-grid-contracts, research-modules-def | Real measured boot, PUF memory, confidential GPU scanout, authenticated HDCP 2.3 sink, leakage & tamper testing |
| E | mesh.hpp, mesh_linux.hpp, mesh_drill.hpp, mesh_cli.cpp, mesh_reliable.hpp | research-meshtastic, research-off-grid-contracts, research-modules-def | Physical serial/BLE radio interoperability, field testing under RF loss, quantum and optical drivers |
| F | off_grid.hpp, blind_delegation.hpp | research-off-grid-contracts, research-modules-def | Attested quantum execution provider, noise-aware soundness calibration |
| G/H | security_status.hpp, cli_main.cpp, desktop_main.cpp, standards_kat_test.cpp, guarded_recovery_veto.pv, committee_epoch_separation.pv | standards-kat-verification, cli-passphrase-smoke, desktop-offscreen-smoke | Independent external cryptographic/systems audit, Gate D/G production activation, physical iOS/Android hardware runs |

All entries are research-only. [Full scope and references](ARCHITECTURE.md).

## Volatile profile, 2026-12-14

| Requirement | Implementation | Regression check | Remaining work |
|---|---|---|---|
| Ephemeral text | Linux sealed-volatile-terminal | volatile-terminal, direct-session-e2e | Trusted display, encrypted hardware memory, mobile and media integration |
| Volatile assembly | reconstruct_in_memory | streaming-files-engine | Remote shard supply and committee refresh |
| Social and anchor approval, seven-day veto | GuardedRecovery | identity-recovery-freshness | Hardware custody, delivery service, durable distributed policy enforcement |

All three are partial. See [scope and research boundaries](VOLATILE_TERMINAL.md).

## Earlier evidence

Combined-tree acceptance evidence. The [consolidation PR](https://github.com/sathvikgajula/hybrid_messaging_system/pull/66) records local and CI results; [migration status](MIGRATION_STATUS.md) distinguishes integrated features from unmet release requirements.

| Requirement | Milestone | Implementation | Sources | Tests | Evidence | Gap | Issue | Status |
|---|---|---|---|---|---|---|---|---|
| ML-KEM-768 / ML-DSA-65 backend | M03 | pyca cryptography backend | `crypto_backend/` | `test_crypto_backend*` | CI + unit | — | — | Complete |
| sealed-pq-v1 envelope | M04 | seal/open/verify | `pq_envelope.py` | `test_pq_envelope`, `test_cor_offline_and_suite` | unit | — | #34 | Verified |
| PQ identities | M05 | dual SIG/KEM bundles | `pq_identity.py` | `test_pq_identity` | unit | Rotation/revocation UX | #38 | Partial |
| PQ relay auth | M05-02 | ML-DSA auth | `pq_auth.py`, `server.py` | `test_pq_auth`, `test_pq_relay` | unit | Durable replay edge paths | #37 | Partial |
| GUI PQ messaging | M07 | GUI uses `pq_client` | `client_gui.py`, `pq_client.py` | `test_pq_client` | unit/integ | — | — | Verified |
| Networked CLI PQ | M07 / COR-07 | shared `pq_client` + live CLI process | `client_app.py`, `pq_client.py` | `test_cor_cli_pq`, `test_cor_cli_live_relay` | live uvicorn subprocess | Long production soak / GUI interop | #40 | Verified |
| Suite policy relay | COR-02 | sender∩recipient + PQ envelope check | `server._accept_envelope` | `test_cor_offline_and_suite`, `test_cor_08_pq_cutover` | regression | — | #35 | **Complete** |
| Offline open / TTL | COR-03 | `MESSAGE_MAX_AGE` open + inbox expire | `pq_envelope.open_envelope`, `database.expire_messages`, `/inbox` | `test_cor_offline_and_suite` | regression | Operator stamp of `created_at=0` rows (documented, not waived) | #36 | **Complete** |
| Strict parse | COR-01 | `strict_json_loads` on `/send`, `/register`, `/identity/migrate-pq`, `/inbox`, `/inbox/ack`, `/ice`, `/xftp/create`, WS; app JSON body stream cap | `protocol.py`, `server.py` | `test_cor_offline_and_suite`, `test_cor_migrate_pq` | regression | Proxy/ASGI early body reject is deploy-time (documented) | #34 | **Complete** |
| Durable delivery/ack | COR-04 | non-destructive fetch + ack | `database.py`, `server.py`, GUI ack | `test_cor_durable_ack` | regression | Crash mid-ack paths still expanding | #37 | Partial |
| Identity confirm pin + PQ rotation | COR-05 | pin reviewed bundle; authenticated PQ→PQ rotate | `client_gui.confirm_key`, `pq_rotate.py`, `server./identity/rotate-pq` | `test_cor_confirm_key`, `test_cor_05_pq_rotation` | regression | GUI soak / contact notify UX | #38 | Implemented+Tested |
| Classical→PQ migrate | COR-06 | API + shared `pq_migrate` + CLI/GUI + live CLI process | `server.py`, `pq_migrate.py`, `client_app.py`, `client_gui.py` | `test_cor_migrate_pq`, `test_cor_migrate_recover`, `test_cor_cli_live_relay` | live uvicorn subprocess | Production soak / multi-device | #39 | Partial |
| Acceptance taxonomy | COR-00 | status + traceability honesty | `docs/MIGRATION_STATUS.md`, this file, `docs/BACKLOG.md` | n/a (docs) | combined-tree reconciliation | See milestone 17 and consolidation PR | #33 | Verified |
| No classical fallback | COR-08 | PQ-required signup/register/messaging | `pq_client.py`, `server._accept_envelope`, GUI/CLI | `test_cor_08_pq_cutover` | PR #59/#64 + CI | — | #41 | **Complete** |
| Local persist perf | COR-09 | session-cached KDF | `keyfile.py`, `client_gui._persist` | `test_cor_persist_session` | unit + `docs/SMOKE_BENCH_CHECKPOINT.md` | Retained plaintext partials; platform and backup access verification | #42 | Partial |
| Groups security/scale | M08/COR-10 | pairwise fan-out + epoch | `protocol.pack_group`, `client_gui._ingest_group` | `test_cor_group_epoch` | unit | Scale benches | #43 | Partial |
| XFTP complete | M09/COR-11 | chunked AES + PQ key + AAD | `xftp.py`, `protocol.xftp_*` | `test_cor_xftp*` | unit | 4 GiB transfer/recovery under quota | #44 | Partial |
| Forward secrecy | M10/COR-12 | feasibility only (not in path) | ADR 0005, `docs/SESSION_LIBRARY_EVAL.md`, `experiments/pq_session_feasibility/` | optional harness | SPQR cargo + ratchetkit | Reviewed Python stack + AGPL/owner decision | #45 | Designed + feasibility |
| Post-compromise | COR-13 | depends COR-12 | same | same | same | Operational integration | #46 | Designed + feasibility |
| PQ voice media | M11/COR-14 | signaling only | ADR 0006 | signaling tests; `experiments/media_capability/` | capability probes only | Media encryption | #47 | Designed |
| Hybrid PQ TLS | M12/COR-15 | staging HTTPS/WSS + profiles | ADR 0007, `deploy/tls-staging/`, `scripts/run_tls_staging_harness.sh`, `cor15_relay_https_probe.py`, `docs/COR15_TLS_STATUS.md` | harness report (gitignored) | preferred/required profiles; app register→XFTP/WSS hybrid | Stock GUI Python; prod Caddy | #48 | Implemented/tested (staging paths+profiles); not Complete |
| E2E benchmarks | M14/COR-16 | local live relay harness | `scripts/app_bench_cor16.py` | HTTP, WS, XFTP, fan-out | `docs/APP_BENCH_COR16.md` | Larger classes / sustained workloads | #49 | Partial |
| Capacity/profile | COR-17 | warm outbox growth / relay RSS | `scripts/app_bench_cor16.py` | local samples | `docs/evidence/app_bench_cor16_latest.json` | Sustained concurrency and capacity | #50 | Partial |
| Security verification | M13/COR-18 | adversarial unit | `test_pq_adversarial` | unit | unit | Fuzz + review | #51 | Partial |
| Packaging/platforms | M15/COR-19 | notes | docs/runbook | — | docs | Matrix runs | #52 | Incomplete |
| Release readiness | COR-20 | — | — | — | — | Final matrix | #53 | Incomplete |
