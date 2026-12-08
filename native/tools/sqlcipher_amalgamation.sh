#!/usr/bin/env bash
# Generate pinned SQLCipher 4.21.0 amalgamation (sqlite3.c / sqlite3.h / LICENSE.md)
# without Python. Transitive build tools required: sh, tar, make, C compiler, sha256sum/shasum.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <sqlcipher-4.21.0.tgz> <output-dir>" >&2
  exit 2
fi

ARCHIVE="$1"
OUTPUT="$2"
COMMIT="367f8d64f4252a7c1dd478a56ebe4b31c66b1867"
EXPECTED_SHA256="d8f55dc37dcb76d23f0ee68c279a34929e152e3593cf61f01333c08478c0e5a2"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA256="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
else
  ACTUAL_SHA256="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
fi

if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  echo "error: unexpected SQLCipher 4.21.0 source archive SHA-256: $ACTUAL_SHA256" >&2
  exit 1
fi

TMPDIR_WORK="$(mktemp -d)"
cleanup() { rm -rf "$TMPDIR_WORK"; }
trap cleanup EXIT

tar -xzf "$ARCHIVE" -C "$TMPDIR_WORK"
SRC="$TMPDIR_WORK/sqlcipher-sqlcipher-${COMMIT:0:7}"
(
  cd "$SRC"
  ./configure --with-tempstore=yes --disable-shared --disable-tcl
  make -j3 sqlite3.c
)

mkdir -p "$OUTPUT"
cp "$SRC/sqlite3.c" "$OUTPUT/sqlite3.c"
cp "$SRC/sqlite3.h" "$OUTPUT/sqlite3.h"
cp "$SRC/LICENSE.md" "$OUTPUT/LICENSE.md"
