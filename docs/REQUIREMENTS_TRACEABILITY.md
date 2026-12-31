# Requirements Traceability Ledger (Canonical Photon-to-Eye + V3 + Historical V1)

**#78 · Local dispatch status.** The [vault](../native/src/vault.cpp) preserves the first completed dispatch decision for each outgoing history row. The [shared queue check](../native/include/sealed/preview_dispatch.hpp) matches active bindings before the CLI, desktop bridge and Qt view report local status. [Cross-client tests](../native/tests/offline_retry.sh) cover ACKs during a PUT and stale queue files before and after acknowledgement. [React tests](../native/apps/react-ui/src/App.test.tsx) distinguish a new cancellation from cleanup in Settings. See [status meanings](adr/0011-preview-boundaries.md#local-queue-status-and-acknowledgement).

**#76 and #78 · Client recovery after a lost reply.** The [process driver](../native/tests/offline_retry.sh) restarts the ordinary mailbox after the test server withholds a committed reply. The [client fixture](../native/tests/offline_retry_fixture.cpp) checks a single admission, receipt continuity, retry counts, durable cancellation, duplicate reads, mobile output buffers and replay rejection. The CLI imports the same acknowledgement twice. See [protocol coverage and limits](v2/MAILBOX_HARNESS.md#client-recovery-after-a-lost-reply).

**#76 · Lost upload replies.** The [storage subprocess](../native/tests/mailbox_restarts_test.cpp) uses the [test fixture](../native/tests/mailbox_fixture.cpp) to interrupt a committed PUT and check both grant budgets. Two [loopback tests](../native/tests/services_e2e_test.cpp) capture the encoded reply before the server exits, check the original receipt after restart and reject changed bytes in the occupied slot. See [reproduction and limits](v2/MAILBOX_HARNESS.md#lost-upload-replies).

**#75 and #82 · Transport reports.** The [CI workflow](../.github/workflows/test.yml) uses the [verifier](../native/tools/transport_evidence.mjs) before and after each supported mailbox service run. [Negative tests](../native/tests/transport_evidence_test.mjs) cover stale or mixed reports, missing and duplicate protocols, changed binaries, pin or identity disagreement, timing bounds and inconsistent packet loss. See [scope and reproduction](v2/TRANSPORT_GATE.md#checking-ci-recovery-reports).

**#75 · Stalled HTTP/3 reads.** The [service fixture](../native/tests/services_e2e_test.cpp) checks the HTTP/3 port, negotiated protocol, pinned key, timing and identity after the server resumes. It also runs the HTTP/2 case with a separate client. The [request loop](../native/src/services.cpp) reserves time for a QUIC reconnect within one read budget. See [evidence limits](v2/TRANSPORT_GATE.md#mailbox-recovery-under-packet-loss).

**#75 · Mailbox recovery under packet loss.** The [service test](../native/tests/services_e2e_test.cpp) stalls a pinned HTTP/2 connection and checks one fresh request on the same client against the original node and verification keys. The [Linux harness](../deploy/controlled/netns_blackout_check.sh) measures loopback drops during this suite. [Reporting tests](../native/tests/netns_loss_test.sh) cover unsupported hosts, incorrect settings, counter changes and mode selection. See [scope and reproduction](v2/TRANSPORT_GATE.md#mailbox-recovery-under-packet-loss).

**#78 · Completed history imports.** The [vault](../native/src/vault.cpp) checks the journal, any receipt and every archived operation on a [completed retry](v2/IDENTITY_GATE.md#history-import-and-local-trust). [Restart tests](../native/tests/vault_restarts_test.cpp) exercise a rollback of history alone, changed receipts, overlap and a receipt-free 252-row archive. The [client test](../native/tests/client_test.cpp) checks trust and a queued wire after an unsuccessful retry. [Qt](../native/tests/desktop_ui_test.cpp) covers the trust display and the [mobile ABI](../native/tests/mobile_abi_test.cpp) covers the output count on error.

**#78 · Recent conversation history.** The [vault query](../native/src/vault.cpp) selects a bounded suffix without loading encrypted wire data for display. The [cross-client fixture](../native/tests/offline_retry_fixture.cpp) and [CLI driver](../native/tests/offline_retry.sh) check restart order, mobile and desktop windows, and unchanged inspection of retained wires. The [React test](../native/apps/react-ui/src/App.test.tsx) checks scrolling when a full window advances.

**#78 · Incomplete queues and late receipts.** The [vault](../native/src/vault.cpp) checks queued bindings against the [desktop snapshot](../native/include/sealed/preview_dispatch.hpp). The [subprocess fixture](../native/tests/offline_retry_fixture.cpp) covers missing sends after relay acceptance, a missing receipt directory, a substituted file, blocked manual and background operations, exact restoration, repeated receipt staging and an ACK during a batch. [Vault restart tests](../native/tests/vault_restarts_test.cpp) include an existing schema 11 store without the lookup index.

**#78 · Receiving across gaps.** [Desktop polling](../native/include/sealed/preview_inbox.hpp) selects later and delayed slots within a fixed request budget. [Polling tests](../native/tests/inbox_poll_test.cpp) cover idle overhead, late checks, exhaustion and call controls. [Vault tests](../native/tests/vault_restarts_test.cpp) exercise schema 10 upgrade, failed commits, overlapping writers and repeated slots. The [cross-client fixture](../native/tests/offline_retry_fixture.cpp) checks authenticated delivery across a cancellation, late receipt and duplicate prevention after restart.

**#78 · Offline retry across clients.** The [process driver](../native/tests/offline_retry.sh) and [fixture](../native/tests/offline_retry_fixture.cpp) cover the CLI, [desktop dispatch](../native/include/sealed/preview_dispatch.hpp), mailbox, mobile ABI, recovery past 250 rows, lost cursor and ledger, receipt interruption, cancellation, recipient holds and the 2,048-ID limit. [Vault restarts](../native/tests/vault_restarts_test.cpp) exercise interrupted migration and cancellation. [Queue regressions](../native/tests/codec_fuzz_regression_test.cpp) check exact matching, ambiguity, unrelated entries, sequence preservation and incomplete reads. [Scope and remaining gaps](adr/0011-preview-boundaries.md#offline-retry-across-clients) apply to this P0 evidence.

**#76 · P0 mailbox lifetime and quota.** The [startup guard](../native/apps/mailbox_storage.hpp), [request clock](../native/src/services.cpp) and [storage transactions](../native/src/mailbox.cpp) have [launcher](../native/tests/mailbox_startup_test.sh), [lifetime](../native/tests/mailbox_lifetime_test.cpp), [quota](../native/tests/mailbox_test.cpp), [crash](../native/tests/mailbox_restarts_test.cpp) and [loopback](../native/tests/services_e2e_test.cpp) coverage. See [test boundaries](v2/MAILBOX_HARNESS.md#preview-expiry-and-deletion). Multi-host and independent acceptance remain open.

**#79 · P0 mobile output capacity.** [Mobile C ABI](../native/mobile/src/mobile_abi.cpp) supplies buffer limits to the [client](../native/src/client.cpp) before vault writes. [Direct messaging tests](../native/tests/direct_messaging_client_e2e_test.cpp) cover short prekey, send, plaintext and acknowledgement buffers, exact-size retries after reopen, replay refusal and acknowledgements with zero data outputs. The [session size calculation](../native/src/direct_session.cpp) includes the first reply's key confirmation. Gate D remains closed.

**#78 · Desktop outbox.** [Queue validation](../native/include/sealed/outbox_codec.hpp), [native bridge](../native/apps/bridge/sealed_desktop_bridge.cpp) and [shared controls](../native/apps/react-ui/src/useOutbox.ts) enforce the [unreadable queue policy](adr/0011-preview-boundaries.md#unreadable-desktop-outbox). [Codec](../native/tests/codec_fuzz_regression_test.cpp), [bridge](../native/tests/desktop_bridge_test.cpp) and [UI tests](../native/apps/react-ui/src/App.test.tsx) cover partial reads, withheld dispatch, recovery, stale responses and cancellation.

**#75 · Transport sockets.** [Socket creation and acceptance](../native/src/transport_socket.hpp) and [macOS helper launch](../native/src/macos_helper_spawn.hpp) are exercised by [child-process tests](../native/tests/socket_exec_test.cpp). The [controlled service test](../native/tests/services_e2e_test.cpp) covers active clients, rejection of stale pins, retained mailbox identity and exact reads after restart. [Scope and limits](v2/TRANSPORT_GATE.md#socket-lifetime-and-certificate-replacement).

**#78 · Desktop preview.** The [local capability](../native/apps/desktop-tauri/capabilities/default.json) grants no core or plugin permissions. The [React test](../native/apps/react-ui/src/App.test.tsx) covers status refresh, failure and lock. The [macOS WebView test](../native/apps/desktop-tauri/tests/window_focus.rs) uses a test-only bridge and a second window for focus transfer. Real OS authorization changes, cross-platform parity and independent review remain separate checks.

**#72 · Read-only directory.** [Offline issuer](../native/apps/directory_local_main.cpp) → [public reader](../native/apps/authority_node_main.cpp) → [verification and refusal criteria](v2/IDENTITY_GATE.md#read-only-controlled-directory). [Operator tests](../native/tests/directory_offline_test.sh) cover one successful concurrent renewal, recovery of the preceding digest and refusal before TLS. [Handler](../native/tests/directory_freshness_test.cpp) and [daemon](../native/tests/services_e2e_test.cpp) tests cover signed state, live expiry, network write refusal and restart. OS-level isolation needs separate evidence.

**#72 · Controlled directory.** [Service time checks](../native/src/services.cpp), [checkpoint and endorsement policy](../native/src/network.cpp), [handler tests](../native/tests/directory_freshness_test.cpp), [partition and conflict tests](../native/tests/network_test.cpp), [process restart](../native/tests/services_e2e_test.cpp) and [descriptor expiry](../native/tests/recovery_test.cpp) support the [five-minute policy and measured renewal costs](v2/IDENTITY_GATE.md#controlled-directory-checkpoint-freshness). No independent-host, rollback-resistant time or physical qualification claim.

**#78 · P0 history imports.** [Crash and concurrency tests](../native/tests/vault_restarts_test.cpp), [active destination tests](../native/tests/client_test.cpp), [CLI reporting](../native/tests/cli_smoke.sh) and [process measurements](../native/bench/2026-12-22/import-macos-arm64.csv) support [the recovery contract](v2/IDENTITY_GATE.md#history-import-and-local-trust). Sustained live interoperability and independent review remain open.

**#77 · Interrupted transfer.** [Repair](../native/tests/files_4gib_soak.cpp), [resume accounting and receipt binding](../native/tests/network_4gib_soak.cpp), [scratch cleanup](../native/tests/soak_workspace_test.sh) and [local samples](../native/bench/2026-12-21/file-soak-macos-arm64.txt) support [V2-09](v2/FILES_GATE.md). Operational key delivery, tests across independent hosts and external review remain open.

**#72 · P0 preview.** [First-contact trust and conflicting roots](v2/IDENTITY_GATE.md#peer-key-continuity-in-the-p0-preview) map to [transaction tests](../native/tests/vault_restarts_test.cpp), [client and mobile tests](../native/tests/direct_messaging_client_e2e_test.cpp), [desktop verification](../native/tests/desktop_bridge_test.cpp), [queued dispatch](../native/tests/blackout_acceptance_test.cpp) and [storage samples](../native/bench/2026-12-21/peer-pin-macos-arm64.csv). This is partial evidence for the shared clients in #78 and #79. Directory freshness, authorized replacement and independent review remain open.

**#80 · RES.** [Two-way Opus](v2/MEDIA_GATE.md#two-way-voice-across-namespaces) maps to [endpoint scheduling](../native/research/media_relay/duplex.hpp), `research-media-relay-voice`, the [two-interface relay](../native/research/media_relay/isolated_test.cpp) and [per-direction evidence checks](../deploy/controlled/verify_duplex.awk). Require 250 authenticated decodes and 125 stale-context rejections each way. This covers one Linux host with an out-of-band test pipe. Independent devices, approved key establishment and member removal remain open.

**#80 · RES.** The [simulated audio clock control](v2/MEDIA_GATE.md#audio-clock-control-for-the-separate-mac-test) exercises cumulative 48 kHz accounting, real overflow and boundary conditions in `media-playout-clock`. Mac CI records both late wakes and declined writes. Device playback remains unmeasured.

**#80 · RES.** [Paced Opus subscriptions](v2/MEDIA_GATE.md#paced-opus-subscriptions) map to [the audio fixture](../native/research/media_relay/voice.hpp), [socket-free controls](../native/research/media_relay/voice_test.cpp) in `research-media-relay-voice`, the [namespace processes](../native/research/media_relay/isolated_test.cpp) and [cross-process accounting](../deploy/controlled/media_relay_netns.sh). The [ordered publisher](../native/research/media_relay/publisher.hpp) maps to authenticated payload parity and exception controls in the same CTest. The [log validator](../deploy/controlled/verify_voice.awk) checks dispatch, scheduled completion, omitted copies, decoded frames and PLC by slot count, planned loss, worker count and pair. Retain all cold ticks. Physical endpoints, sustained competing video, real loss detection, removal and independent review remain outstanding.

**#80 · RES.** [Relay acceptance](v2/MEDIA_GATE.md#receiver-verification) maps to [the fixture](../native/research/media_relay/media_relay_test.cpp), `research-media-relay-verifier` and `research-media-sfu-relay`. The former checks rejection and ordering in memory. The latter requires exact counts through a separate UDP relay. Historical runs decrypted only the first receiver. Production key management, enforced relay-only routing between independent devices and sustained multi-party calls remain blocked. [PR #166 measurements](PROJECT_MEMORY.md) cover a separate P0 native path.

The separate [Linux namespace trial](v2/MEDIA_GATE.md#three-isolated-linux-network-namespaces) checks private routes, relay forwarding and first-key-only rejection on a shared kernel. It uses generated traffic and no real group admission.

#80 · [15.89 fps diagnosis and new measurements](v3/VIDEO_EVIDENCE_2026-12-21.md#why-1589-frames-per-second) covers bounded cold-start decoding, explicit losses and the optional ten-minute native test. Physical presentation, audio and production gates remain outstanding.

[Video evidence and reproduction](v3/VIDEO_EVIDENCE_2026-12-21.md) · #80 • 12f8a89 reassembled 90 frames with 25 observed at the native poll. The follow-up traces individual IDs. Physical and multi-peer acceptance remain blocked.

The [December 21 checkpoint](v3/HANDOVER_2026-12-21.md) records #72–82 and A–J against 5db8350 with the current local candidate, including negative results. #80 tracks the [hosted playout failures, worker and output buffer tests](MEDIA_QUALITY_ACCEPTANCE.md#first-pr-run-and-bounded-decode). Physical qualification remains outstanding. Older counts below describe their respective checkpoints.

> Authoritative architectural specification: [`docs/PHOTON_TO_EYE_MASTER_SPEC.md`](PHOTON_TO_EYE_MASTER_SPEC.md)  
> Active Milestone 18 issue parity ledger: [`docs/v3/ISSUE_PARITY_AUDIT.md`](v3/ISSUE_PARITY_AUDIT.md)

## 1. Canonical Photon-to-Eye Axioms & Deployment Profiles (2026-12-15)

| Req ID | Requirement | Linked Issues | Authoritative Code / Spec | Automated Verification | Honest Status & Remaining Boundary |
|---|---|---|---|---|---|
| **P2E-AX1** | Zero local persistence on strict user endpoint (`P2`); role-specific durable state separated cleanly | `#78`, `#79` | `docs/PHOTON_TO_EYE_MASTER_SPEC.md`, `volatile_terminal.cpp`, `endpoint_hal.hpp` | `volatile-terminal`, `research-modules-def` | **Partial (`P1` Linux volatile / `P2` Hardware Pending):** `P0` uses encrypted SQLCipher (NOT stateless); `P2` read-only measured boot + PUF RAM encryption pending hardware. |
| **P2E-AX2** | Zero public internet / ISP / cellular / cloud reliance (`TransportHAL` off-grid stack) | `#75`, `#76`, `#80` | `off_grid.hpp`, `mesh_reliable.hpp`, `netns_blackout_check.sh` | `blackout-independence-acceptance`, `research-modules-def`, Ubuntu `netns` + two-ns `veth` CI | **Tested (Simulated/Loopback/Netns) · Hardware Pending:** Physical 2-radio LoRa, physical 2-host LAN/wired A/V, and E3 physical-layer spectrum links pending hardware. |
| **P2E-AX3** | Post-quantum & long-lasting security (`FIPS 203/204/205`, `SCAM1/SCAH1`, lattice/QKD research) | `#72`–`#77`, `#81` | `crypto.hpp`, `crypto_agility.hpp`, `direct_session.hpp`, `standards_kat_test.cpp` | `standards-kat-verification`, `crypto-agility-migration`, ProVerif (27/27), Tamarin (37+2) | **Verified (Core PQ Primitives) · Research Pending (B4/A/C2/E3):** Classical Ristretto255 OPRF & subgroup commitments remain isolated in `native/research/`; QROM & external audit pending. |
| **P2E-AX4** | Sybil-proof IRL trust graph, coercion resistance (`B5` covert anamorphic duress) & 7-day veto | `#72`, `#81` | `guarded_recovery.hpp`, `access_structure.hpp`, `cts_malicious.hpp`, `anamorphic_duress.hpp`, `SafetyNumberModal.tsx` | `identity-recovery-freshness`, `research-general-access-lsss`, `research-malicious-cts`, `research-anamorphic-duress` | **Tested (Recovery/LSSS/B5 Threat Model) · Research & Hardware Pending:** IRL is a social assumption; `B5` operational PQ anamorphic construction & `SOVS2` ZK remain gated/research. |
| **P2E-AX5** | Hard physical boundary (Photon-to-Eye & Speaker-to-Ear gaps; full-chain hardware attestation) | `#78`, `#80` | `endpoint_hal.hpp` (`DeploymentProfile`, `admit_strict_session`, `AttestationEnvelope`, `ProtectedOutputController`) | `research-modules-def` | **Designed + Fail-Closed HAL Tested · Hardware Pending:** Commodity desktop WebView exposes displayed plaintext; NVIDIA CC + PPCIE + protected scanout + HDCP 2.3 panel bench pending. |
| **P2E-PROF-P0** | Practical cross-platform messenger & private preview (`Sealed.app`, CLI, Qt, iOS, Android) | `#78`, `#79`, `#80`, `#82` | `sealed_desktop_bridge.cpp`, `message_classifier.hpp`, `call_session.hpp`, `native/apps/react-ui/`, `native/apps/desktop-tauri/` | `desktop-bridge-security` (135+ assertions, Release & ASan/UBSan), Vitest (7/7), Playwright+Axe (0 violations), `package_macos_react.sh` | **Integrated + Tested (Preview) · Production Gates D & G CLOSED:** Windows installer, Linux Tauri, networked mobile preview & external audit pending. |
| **P2E-MEDIA-CLOCK** | One playout duration per tick and distinct canvas writes | #80 | `media_call.cpp`, `call_session.hpp`, `CallsWorkspace.tsx` | `media-playout-clock`, `media-capacity-replay`, Vitest, conditional `media-codec-only` | [Local simulation](MEDIA_QUALITY_ACCEPTANCE.md). UDP and camera qualification, relay-only production and review remain outstanding. |
| **P2E-PROF-P1** | Linux volatile text terminal (`mlockall`, `RLIMIT_CORE=0`, zero DB) | `#78` | `native/apps/volatile_terminal.cpp`, `docs/VOLATILE_TERMINAL.md` | `volatile-terminal` (Linux CI) | **Implemented + Tested (Linux):** Text-only; assumes trusted OS/terminal/display; NOT full `P2`. |
| **P2E-PROF-P2** | Strict Photon-to-Eye hardware-attested session admission (zero silent downgrade) | `#78`, `#82` | `endpoint_hal.hpp::admit_strict_session` | `research-modules-def` | **Fail-Closed Gate Verified · Hardware Pending:** Refuses admission and refuses downgrade to `P0`/`P1` whenever any chain link lacks fresh attestation. |

## 2. Module A–J & Milestone 18 (`#72`–`#82`) Cross-Mapping

| Mod ID | Scope | Issues | Primary Sources | Automated CTest / Tool | Current Status |
|---|---|---|---|---|---|
| **MOD-A1..A4** | Distributed Committee DPSS, DKG, MVBA, `CPAE1`, Multi-Process | `#81` | `committee.hpp`, `dkg.hpp`, `mvba.hpp`, `committee_peer_channel.hpp`, `committee_node.cpp` | `research-committee-multiprocess`, `research-committee-blackbox`, `research-committee-encrypted-transport`, `research-mvba-recovery` | Tested (4/7-node local IPC) · PQ commitments & multi-host physical bench pending |
| **MOD-B1..B4** | Private Enrollment (`SOVS2`), Tracing, General LSSS, PQ Migration | `#72`, `#81` | `cts_malicious.hpp`, `oprf_relation_checker.hpp`, `access_structure.hpp`, `collaborative.hpp` | `research-malicious-cts`, `research-general-access-lsss`, `research-guardian-algebra` | Tested (Classical Ristretto/LSSS + `SOVS2` fail-closed) · Blinded ZK / PQ OPRF pending |
| **MOD-B5** | Covert Anamorphic Duress Signaling (Restored Axiom 4 Milestone) | `#72`, `#81` | `native/research/anamorphic_duress.hpp`, `native/research/anamorphic_duress_test.cpp` | `research-anamorphic-duress` | Designed + Threat-Model / Negative-Test Harness Verified · Operational PQ construction pending |
| **MOD-C1..C2** | Crash-Safe TPM 2.0 Epoch Ratchet & Quantum Erasure-Free Interfaces | `#72`, `#82` | `tpm_ratchet.hpp`, `ratchet_journal.hpp`, `quantum_erasure.hpp` | `research-ratchet-quantum`, `research-tpm-ratchet` (Linux libtpms) | Tested (Emulator/WAL) · Physical discrete TPM 2.0 bench & quantum OSS/WE pending |
| **MOD-D1..D3** | Stateless Terminal, Capability HAL, Confidential GPU & Protected Scanout | `#78`, `#80` | `volatile_terminal.cpp`, `endpoint_hal.hpp`, `off_grid.hpp` | `volatile-terminal`, `research-modules-def` | Fail-Closed HAL Verified · Physical PUF/CC-GPU/HDCP 2.3 panel hardware pending |
| **MOD-E1..E3** | Off-Grid LoRa Control (`RREC1`), Isolated LAN/Netns, Physical-Layer Spectrum/QKD | `#75`, `#76`, `#80` | `mesh_reliable.hpp`, `mesh_linux.hpp`, `netns_blackout_check.sh`, `off_grid.hpp` | `research-meshtastic`, `research-modules-def`, `blackout-independence-acceptance`, Ubuntu `netns`/`veth` CI | Tested (Sim/Loopback/Netns) · Physical Heltec LoRa V3, physical LAN & E3 optics pending |
| **MOD-F** | Blind & Verifiable Delegated Quantum Computation | — | `blind_delegation.hpp` | `research-modules-def` | Tested (Corrected $d/(d+t)$ soundness & fail-closed provider) · Quantum provider pending |
| **MOD-G** | Complete Usable Cross-Platform Messenger (`P0`) | `#73`, `#74`, `#77`, `#78`, `#79`, `#80` | `client.cpp`, `sealed_desktop_bridge.cpp`, `react-ui/`, `desktop-tauri/`, `mobile/` | `desktop-bridge-security`, `direct-messaging-client-e2e`, `streaming-files-engine`, Vitest, Playwright/Axe, `SealedMobileSmoke` | Integrated + Tested (macOS Preview + Linux Qt/CLI + Mobile Shells) · Gates D/G closed |
| **MOD-H** | Formal Verification, KATs, Sanitizers, Fuzzing & Independent Audit | `#72`–`#82` | `standards_kat_test.cpp`, `codec_fuzz_regression_test.cpp`, `formal/`, `formal/tamarin/` | 58+ Release CTests, ASan/UBSan, ProVerif 2.05 (27/27), Tamarin 1.12.0 (37+2), SBOM | Verified Locally/CI · QROM proof & independent external human audit pending |
| **MOD-I** | CI Governance, Packaging & PQ Signed Updates (`SLUR2`) | `#82` | `.github/workflows/test.yml`, `package_macos_react.sh`, `update_manifest.hpp` | `release-update-manifest-verify`, `packaging-install-audit`, GitHub Actions | Implemented + Audited · Offline owner SLH-DSA keys, notarization & Windows installer pending |
| **MOD-J** | Persistent Architectural & Project Memory | `#82` | `docs/PHOTON_TO_EYE_MASTER_SPEC.md`, `docs/PROJECT_MEMORY.md`, `docs/RESEARCH_REFERENCES.md` | Synchronized per commit | Active & Maintained |

---

## 3. Final consolidation & Milestone 17 retirement, 2026-12-15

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
