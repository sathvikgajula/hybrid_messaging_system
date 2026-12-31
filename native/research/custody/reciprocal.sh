#!/usr/bin/env bash
# Run only against a new disposable software token on a synthetic group.
set -euo pipefail
umask 077
[[ $# == 2 || ( $# == 3 && $3 == --measure ) ]] || exit 64
[[ -n ${SOFTHSM_MODULE:-} && -n ${SOFTHSM_INCLUDE:-} ]] || exit 64
[[ $SOFTHSM_MODULE == /* && $SOFTHSM_INCLUDE == /* && -f $SOFTHSM_MODULE && -f "$SOFTHSM_INCLUDE/pkcs11.h" ]] || exit 64
[[ $1 == /* && -x $1 && $2 == /* && -x $2 && $EUID != 0 ]] || exit 64
src=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d /tmp/sealed-mls-test.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT
cd "$d"
ulimit -c 0
mkdir tokens
export SOFTHSM2_CONF="$d/softhsm2.conf" SEALED_TRIAL_PROVIDER="$d/provider"
export SEALED_TEST_TOKEN=isolated
FIXTURE_PIN=$(openssl rand -hex 12)
export FIXTURE_PIN
printf 'directories.tokendir = %s/tokens\n' "$d" > "$SOFTHSM2_CONF"
softhsm2-util --module "$SOFTHSM_MODULE" --init-token --free --label sealedTrial \
  --so-pin "$(openssl rand -hex 12)" --pin "$FIXTURE_PIN"
"${CXX:-c++}" -std=c++20 -O2 -Wall -Wextra -Werror -I"$SOFTHSM_INCLUDE" \
   "$src/provider.cpp" "-Wl,-rpath,$(dirname "$SOFTHSM_MODULE")" "$SOFTHSM_MODULE" -o "$SEALED_TRIAL_PROVIDER"
if [[ $# == 3 ]]; then
  node "$src/paired.mjs" "$1" "$2" > paired.csv
  cat paired.csv
  node "$src/summarize.mjs" paired.csv
else
  "$1" --token-reciprocal "$2"
fi
"$SEALED_TRIAL_PROVIDER" empty </dev/null
echo 'PASS no token secret keys after the group fixture exits'
