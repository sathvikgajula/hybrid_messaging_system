# Historical COR disposition (accountable status)

Reviewed 2026-12-07 against main. V2 successors do **not** auto-close COR issues. Disposition codes: **Open** (acceptance unmet), **Partial** (V1 and/or V2 evidence exists; gaps remain), **Blocked** (external/review dependency), **Supersede-propose** (architecture changes acceptance; needs owner approval before closing).

| Issue | Title theme | Disposition | Evidence / gap |
|---|---|---|---|
| #37 | Delivery / replay / ACK | Partial | V1 durable paths; V2 vault handoff + mailbox exact retry. Full client/group lifecycle pending. |
| #38 | Identity rotation | Partial | V1 rotation tests; V2 identity research harness. Operational directory still open (#72). |
| #39 | RSA migration | Supersede-propose | V2 offline history import with fresh trust replaces live RSA migration; no ratchet export. Needs owner supersession before close. |
| #40 | CLI clients | Partial | V2 shared core + CLI/desktop shells. Cross-client messaging soak blocked on gates D/G. |
| #42 | Encrypted storage | Partial | V2 SQLCipher vault + platform wrap. Mobile/platform restore incomplete. |
| #43 | Groups | Blocked | Gate G / OpenMLS research only (#74). |
| #44 | Attachments / 4 GiB | Partial | Research shards; Tink+OpenSSL helper proven locally; CI pin + 4 GiB soak outstanding (#77). |
| #45 | Forward secrecy | Blocked | Gate D (#73). |
| #46 | PCS | Blocked | Gate D (#73). |
| #47 | PQ media | Partial | SFrame research (#80); no session-derived keys. |
| #48 | Hybrid TLS | Partial | Pure-PQ TLS + multi-stream TCP H2 (`nghttp2`) + multi-stream UDP H3 (`nghttp3` + OpenSSL QUIC with address validation); WAN soak/interop open (#75). |
| #49 | E2E benchmarks | Open | V2-14 workloads. |
| #50 | Capacity | Partial | Mailbox quotas; system capacity matrix open. |
| #51 | Review / fuzzing | Partial | Framing fuzz + sanitizers; independent review outstanding. |
| #52 | Packaging | Open | SBOM/provenance/update chain in V2-14. |
| #53 | Release readiness | Open | Mandatory gates still unmet. |
