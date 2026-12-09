#!/usr/bin/env bash
set -euo pipefail

# Provisions a pure-PQ ML-DSA-65 CA, per-node certificates, and mandatory SHA-256 SPKI pins
# for a controlled private Sealed V3 cluster (1 Authority, 4 Witnesses, 3 Mailboxes).
# Requires OpenSSL >= 3.5 (no Python).

OUT_DIR="${1:?usage: provision_cluster.sh <cluster-state-dir> [openssl-bin]}"
OPENSSL_BIN="${2:-openssl}"

if ! command -v "$OPENSSL_BIN" >/dev/null 2>&1; then
  echo "FAIL: OpenSSL binary not found: $OPENSSL_BIN" >&2
  exit 1
fi

umask 077
mkdir -p "$OUT_DIR/pki" "$OUT_DIR/authority" "$OUT_DIR/logs" "$OUT_DIR/pids"
for i in 1 2 3 4; do mkdir -p "$OUT_DIR/witness-$i"; done
for i in 1 2 3; do mkdir -p "$OUT_DIR/mailbox-$i"; done

# 1. Pure-PQ ML-DSA-65 Cluster CA
"$OPENSSL_BIN" genpkey -algorithm mldsa65 -out "$OUT_DIR/pki/ca.key"
"$OPENSSL_BIN" req -x509 -new -key "$OUT_DIR/pki/ca.key" -days 365 \
  -subj "/CN=Sealed-V3-Controlled-Cluster-CA" \
  -out "$OUT_DIR/pki/ca.crt"

# 2. Issue pure-PQ ML-DSA-65 leaf cert + record mandatory SHA-256 SPKI pin per node
issue_node_cert() {
  local name="$1"
  local cn="$2"
  local dir="$OUT_DIR/pki/$name"
  mkdir -p "$dir"
  "$OPENSSL_BIN" genpkey -algorithm mldsa65 -out "$dir/node.key"
  "$OPENSSL_BIN" req -new -key "$dir/node.key" -subj "/CN=$cn" -out "$dir/node.csr"
  "$OPENSSL_BIN" x509 -req -in "$dir/node.csr" -CA "$OUT_DIR/pki/ca.crt" -CAkey "$OUT_DIR/pki/ca.key" \
    -CAcreateserial -days 90 -out "$dir/node.crt" 2>/dev/null
  local pin
  pin="$("$OPENSSL_BIN" x509 -in "$dir/node.crt" -pubkey -noout | "$OPENSSL_BIN" pkey -pubin -outform DER | "$OPENSSL_BIN" dgst -sha256 -r | awk '{print $1}')"
  printf '%s\n' "$pin" > "$dir/spki.pin"
  rm -f "$dir/node.csr"
  echo "provisioned $name spki_pin=$pin"
}

issue_node_cert "authority" "sealed-authority.internal"
for i in 1 2 3 4; do issue_node_cert "witness-$i" "sealed-witness-$i.internal"; done
for i in 1 2 3; do issue_node_cert "mailbox-$i" "sealed-mailbox-$i.internal"; done

echo "PASS: Controlled pure-PQ ML-DSA-65 cluster PKI provisioned in $OUT_DIR"
