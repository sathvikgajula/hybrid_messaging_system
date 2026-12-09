# Sealed V3 — Controlled Multi-Host / Multi-Daemon Deployment Package

> **IMPORTANT SCOPE BOUNDARY:** This package provisions **private, controlled, invite-only development/staging infrastructure** (1 Authority, 4 Independent Byzantine Witnesses for 3-of-4 quorum tolerance of `f=1`, and 1–5 Mailbox/Shard Storage Nodes). It does **NOT** authorize public internet deployment, permissionless admission, or production user traffic while Gates D, G, and independent security reviews remain open.

## Topology & Trust Separation

| Role | Binary | Transport Profile | Trust Boundary |
|---|---|---|---|
| **Authority** | `sealed-authority-node` | Pure-PQ TLS 1.3 (`MLKEM768`, `ML-DSA-65`, `TLS_AES_256_GCM_SHA384`, H2/H3) | Issues node credentials & directory snapshots (`SLDR2`); cannot forge witness quorums. |
| **Witnesses (4x)** | `sealed-witness-node` | Pure-PQ TLS 1.3 + mandatory SPKI pin | Independent operators; 3-of-4 quorum ensures honest intersection `|Q1 ∩ Q2| >= 2 > 1` (`SLCP3`, `SLEQ1`). |
| **Mailbox / Shards (1..5x)** | `sealed-mailbox-node` | Pure-PQ TLS 1.3 + mandatory SPKI pin | Untrusted opaque ciphertext & 3-of-5 RS shard storage (`mailbox.db` SQLite WAL + `ML-DSA-65` receipts); holds ZERO message/file/media keys. |

## Quickstart (Controlled Local/Private Cluster)

```bash
# 1. Provision pure-PQ ML-DSA-65 CA, per-node certs, and mandatory SHA-256 SPKI pins
bash deploy/controlled/provision_cluster.sh ./cluster-state

# 2. Launch 1 Authority + 4 Witnesses + 3 Mailbox nodes on private loopback ports
bash deploy/controlled/run_local_cluster.sh ./build/native-v3 ./cluster-state

# 3. Graceful SIGTERM stop
bash deploy/controlled/run_local_cluster.sh --stop ./cluster-state
```

## Security & Operational Controls

- **Zero Python dependencies:** All provisioning, launch, health-check, and systemd unit templates use POSIX shell + OpenSSL 3.5+ CLI only.
- **Privacy-conscious logging:** Daemons log only aggregate health/error events; never log capability bearer tokens, plaintext payloads, or client identities.
- **Hardened Linux systemd unit:** See [`systemd/sealed-mailbox.service`](systemd/sealed-mailbox.service) (`DynamicUser=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryMax=512M`, bound strictly to private interface).
- **Backup & Disaster Recovery:** Snapshot `mailbox.db` via SQLite online backup API (`sqlite3 .backup`), preserve offline `SLH-DSA-SHAKE-192s` authority recovery keys offline, and verify SPKI pins after certificate rotation (`SLTT1`).
