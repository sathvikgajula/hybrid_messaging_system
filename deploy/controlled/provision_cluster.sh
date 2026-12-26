#!/usr/bin/env bash
set -euo pipefail

# Provisions a pure-PQ ML-DSA-65 CA, per-node certificates, and mandatory SHA-256 SPKI pins
# for a controlled private Sealed V3 cluster (1 Authority, 4 Witnesses, 3 Mailboxes).
# Requires OpenSSL >= 3.5 (no Python).

mailboxes_only=0
if [[ "${1:-}" == "--mailboxes-only" ]]; then
  mailboxes_only=1
  shift
fi
OUT_DIR="${1:?usage: provision_cluster.sh [--mailboxes-only] <cluster-state-dir> [openssl-bin]}"
bash "$(dirname "$0")/check_mailbox_roots.sh" "$OUT_DIR" --fresh
# Prefer Homebrew OpenSSL 3.5+ (Apple /usr/bin/openssl is LibreSSL and lacks ML-DSA).
if [[ -n "${2:-}" ]]; then
  OPENSSL_BIN="$2"
elif [[ -x /opt/homebrew/opt/openssl@3/bin/openssl ]]; then
  OPENSSL_BIN=/opt/homebrew/opt/openssl@3/bin/openssl
elif [[ -x /usr/local/opt/openssl@3/bin/openssl ]]; then
  OPENSSL_BIN=/usr/local/opt/openssl@3/bin/openssl
else
  OPENSSL_BIN=openssl
fi

if ! command -v "$OPENSSL_BIN" >/dev/null 2>&1 && [[ ! -x "$OPENSSL_BIN" ]]; then
  echo "FAIL: OpenSSL binary not found: $OPENSSL_BIN" >&2
  exit 1
fi
"$OPENSSL_BIN" list -public-key-algorithms 2>/dev/null | grep -qi 'ml-dsa-65\|mldsa65' || {
  echo "FAIL: $OPENSSL_BIN lacks ML-DSA-65 (need OpenSSL >= 3.5)" >&2
  exit 1
}

umask 077
# Only create PKI/log/pid scaffolding here. Daemon data dirs are created by the
# mailbox daemons on first start. Directory signing uses a separate offline operator root.
mkdir -p "$OUT_DIR/pki" "$OUT_DIR/logs" "$OUT_DIR/pids"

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

if [[ "$mailboxes_only" == 0 ]]; then
  issue_node_cert "authority" "sealed-authority.internal"
  for i in 1 2 3 4; do issue_node_cert "witness-$i" "sealed-witness-$i.internal"; done
fi
for i in 1 2 3; do issue_node_cert "mailbox-$i" "sealed-mailbox-$i.internal"; done

echo "PASS: Controlled pure-PQ ML-DSA-65 cluster PKI provisioned in $OUT_DIR"
