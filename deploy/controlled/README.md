# Sealed V3 — Controlled Multi-Host / Multi-Daemon Deployment Package

> **IMPORTANT SCOPE BOUNDARY:** This package provisions **private, controlled, invite-only development/staging infrastructure** (1 Authority, 4 Independent Byzantine Witnesses for 3-of-4 quorum tolerance of `f=1`, and 1–5 Mailbox/Shard Storage Nodes). It does **NOT** authorize public internet deployment, permissionless admission, or production user traffic while Gates D, G, and independent security reviews remain open.

## Topology & Trust Separation

| Role | Binary | Transport Profile | Trust Boundary |
|---|---|---|---|
| **Directory reader** | `sealed-authority-node` | Pure-PQ TLS 1.3 (`MLKEM768`, `ML-DSA-65`, `TLS_AES_256_GCM_SHA384`, H2/H3) | Serves one pinned public snapshot. Only the separate offline operator holds the directory signing key. |
| **Witnesses (4x)** | `sealed-witness-node` | Pure-PQ TLS 1.3 + mandatory SPKI pin | Independent operators; 3-of-4 quorum ensures honest intersection `|Q1 ∩ Q2| >= 2 > 1` (`SLCP3`, `SLEQ1`). |
| **Mailbox / Shards (1..5x)** | `sealed-mailbox-node` | Pure-PQ TLS 1.3 + mandatory SPKI pin | Untrusted opaque ciphertext & 3-of-5 RS shard storage (`mailbox.db` SQLite WAL + `ML-DSA-65` receipts); holds ZERO message/file/media keys. |

## Quickstart (Controlled Local/Private Cluster)

Use a **fresh cluster path** and unused ports for the Unix-time preview. Provision once. On later starts, skip provisioning and use the same three directories and node IDs. Stop old processes separately and preserve older data for review. Never add a marker to an existing store by hand. A partially initialized cluster also requires review.

For a standalone node, create the parent directory only. The daemon creates the absent `--data-dir` and writes its format marker after initializing both stores. Keep the original 64-hex-digit `--node-id-hex` for restarts. The fixed `--clock` option has been removed.

The example systemd unit uses a new state directory and creates its store at `/var/lib/sealed-mailbox-unix/store`. It skips startup if `/var/lib/sealed-mailbox` exists. Provision the certificate and key separately. Put `SEALED_MAILBOX_NODE_ID=<64 hex digits>` in `/etc/sealed-mailbox/node.env`, replacing the placeholder with the persistent node ID.

```bash
# 1. Provision pure-PQ ML-DSA-65 CA, per-node certs, and mandatory SHA-256 SPKI pins
bash deploy/controlled/provision_cluster.sh ./cluster-state

# 2. Start three loopback mailboxes and any pre-provisioned witnesses
bash deploy/controlled/run_local_cluster.sh ./build/native-v3 ./cluster-state

# 3. Graceful SIGTERM stop for these processes
bash deploy/controlled/run_local_cluster.sh --stop ./cluster-state
```

For the mailbox-only preview, use `--mailboxes-only` as the first option to both scripts, including before `--stop`. The preview launcher does this automatically. On upgrade, stop any old authority daemon first. The new preview leaves independent processes and existing credentials untouched.

## Offline issuance and read-only directory

Use a trusted operator account or separate host. Keep the operator directory inaccessible to the server. The controlled test on one host checks process separation only. The directory reader still needs its own TLS certificate and private TLS key. Keep the CA key off the serving host. The operator tool is a separate build target excluded from the installed bundle.

Start with a new operator directory and an empty destination path that does not exist. Set `OP` to the agreed operator ID and `WITNESSES` to the digest of the independently provisioned quorum. Both are 64 hexadecimal digits. There is no default quorum. The PKI script does not establish witness trust.

```bash
cmake --build ./build/native-v3 --target sealed-directory-local
issuer=./build/native-v3/sealed-directory-local
pin="$("$issuer" init ./operator ./public-1 "${OP:?}" "${WITNESSES:?}")" || exit 1
printf '%s\n' "$pin"
```

Transfer only `public-1/authority.pub` and `public-1/directory.state` into a new, read-only serving directory. Supply the printed checkpoint digest and operator ID to the reader over a trusted channel independent of the files. The pin commits to the authority key ID, witness set, operator, sequence and state. A pin accepted from the same untrusted source as the files would defeat this check.

```bash
./build/native-v3/sealed-authority-node --data-dir ./public-1 \
  --operator-hex "${OP:?}" --checkpoint-hex "${pin:?}" \
  --cert ./cluster-state/pki/authority/node.crt --key ./cluster-state/pki/authority/node.key \
  --h2-port 19440 --h3-port 19540
```

To renew, explicitly issue the next checkpoint on the offline host. Transfer the new public directory and trusted pin, then stop and restart just the reader with the new path and pin. Allow time for transfer and endorsements within the five-minute window. No process signs on a timer or reloads files while running.

```bash
next="$("$issuer" renew ./operator ./public-2 "$OP" "$WITNESSES" "$pin")" || exit 1
```

Use `"$issuer" anchor ./operator "$OP" "$WITNESSES"` to recover the authenticated last digest if output was interrupted. It is historical evidence only. While the checkpoint is still current, `"$issuer" export ./operator ./public-copy "$OP" "$WITNESSES"` re-exports identical signed state without advancing the sequence. An expired predecessor can anchor a renewal. An expired intermediate missing at a client still blocks catch-up. A signing-key transition requires the separate dual-authority and outgoing-quorum procedure and a new linked checkpoint before export. Never reset client trust to work around a gap.

## Security & Operational Controls

- **Zero Python dependencies:** All provisioning, launch, health-check, and systemd unit templates use POSIX shell + OpenSSL 3.5+ CLI only.
- **Privacy-conscious logging:** Daemons log only aggregate health/error events; never log capability bearer tokens, plaintext payloads, or client identities.
- **Hardened Linux systemd unit:** See [`systemd/sealed-mailbox.service`](systemd/sealed-mailbox.service) (`DynamicUser=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryMax=512M`, bound strictly to private interface).
- **Backup & Disaster Recovery:** Snapshot `mailbox.db` via SQLite online backup API (`sqlite3 .backup`), preserve offline `SLH-DSA-SHAKE-192s` authority recovery keys offline, and verify SPKI pins after certificate rotation (`SLTT1`).
