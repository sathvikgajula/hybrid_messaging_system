#!/bin/sh
# Run the RES proof entirely offline with CryptoVerif 2.13.
set -eu
export LC_ALL=C
if [ "$#" -ne 1 ]; then
  echo 'Usage: sh check.sh PATH_TO_CRYPTOVERIF_2.13_SOURCE_TAR_GZ_OR_TRUSTED_BUILD_DIR' >&2
  exit 2
fi

here=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/d2b-cv.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

digest() {
  openssl dgst "-sha$1" < "$2" | awk '{print $NF}'
}

if [ -d "$1" ]; then
  home=$(CDPATH= cd -P "$1" && pwd)
else
  # The digest in OPAM's cryptoverif.2.13 package covers the entire archive.
  expected=f05b70ff9ab72daf6d58fd598b89fcbf8415cf1adfd0c93be8f98c18364d7da1c968be0a42cba7e0b17081f0bf73dd0b1c291ebc6df4306e93008a4a57e5ac61
  cp "$1" "$tmp/source.tar.gz"
  if [ "$(digest 512 "$tmp/source.tar.gz")" != "$expected" ]; then
    echo 'CryptoVerif archive digest mismatch' >&2
    exit 1
  fi
  tar -xzf "$tmp/source.tar.gz" -C "$tmp"
  home=$tmp/cryptoverif2.13
  (cd "$home" && ./build) >&2
fi

library=$(digest 256 "$home/pq.cvl")
if [ "$library" != ae4a65e89f717c21cf25fce990cb6be6606e5441997bedde647d65404c09a865 ]; then
  echo 'Unexpected CryptoVerif pq.cvl digest' >&2
  exit 1
fi
"$home/cryptoverif" -help > "$tmp/version" 2>&1
grep -q '^Cryptoverif 2\.13\. ' "$tmp/version"
# K| lines are key queries, P| lines are payload queries. All unmarked
# transitions are shared. Hash both exact prover inputs, including whitespace.
sed -e '/^P|/d' -e 's/^K|//' "$here/session.cv.in" > "$tmp/composed.cv"
sed -e '/^K|/d' -e 's/^P|//' "$here/session.cv.in" > "$tmp/payload.cv"
cp "$here/d2b.cv" "$tmp/d2b.cv"

run() {
  model=$1
  # Use an absolute library path. A failed query can return status zero.
  if ! (cd "$tmp" && "$home/cryptoverif" -lib "$home/pq" "$model.cv") > "$tmp/log" 2>&1; then
    tail -n 20 "$tmp/log" >&2
    exit 1
  fi
  if [ "${CV_FULL_LOG:-0}" = 1 ]; then
    cat "$tmp/log"
  fi
  if grep -Eq 'Warning:|Error:|Could not prove' "$tmp/log"; then
    grep -E 'Warning:|Error:|Could not prove' "$tmp/log" >&2
    exit 1
  fi
  {
    echo 'CryptoVerif 2.13 -lib pq'
    echo "pq.cvl SHA-256 $library"
    echo "$model.cv SHA-256 $(digest 256 "$tmp/$model.cv")"
    sed -n '/^RESULT Proved /{s/ up to probability .*//;p;}; /^All queries proved\.$/p' "$tmp/log"
  } >> "$tmp/observed"
}
run d2b
run composed
run payload
diff -u "$here/verified.txt" "$tmp/observed"
cat "$tmp/observed"
