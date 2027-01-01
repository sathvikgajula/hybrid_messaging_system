#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ ${SEALED_TEST_TOKEN:-} == isolated && $EUID != 0 && ! -e /dev/tpm0 && ! -e /dev/tpmrm0 ]] || exit 64
[[ $# == 1 && $1 =~ ^(initial|created|synced|prepared|advanced|retired|final)$ ]] || exit 64
readonly boundary=$1
[[ $(ip -o link | wc -l) == 1 && -z $(ip route show default) ]] || exit 64
src=$(cd "$(dirname "$0")" && pwd)
[[ $(stat -f -c %T /tmp) == tmpfs ]] || exit 64
dir=$(mktemp -d /tmp/sealed-token.XXXXXXXX)
bin=$(mktemp -d /tmp/sealed-ops.XXXXXXXX)
pid=''
cleanup(){
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then kill "$pid" || true;wait "$pid" || true;fi
  rm -rf -- "$dir" "$bin"
}
trap cleanup EXIT
cd "$dir"
export HOME="$dir" TPM2_PKCS11_STORE="$dir/p11" SOFTHSM2_CONF="$dir/softhsm2.conf"
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321" TPM2_PKCS11_TCTI="swtpm:host=127.0.0.1,port=2321"
mkdir state p11 tokens
start_anchor(){
  swtpm socket --tpm2 --tpmstate dir="$dir/state" --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 \
    --server type=tcp,port=2321,bindaddr=127.0.0.1 --flags not-need-init,startup-clear &
  pid=$!
  for _ in {1..40}; do
    kill -0 "$pid"
    if tpm2_getrandom 1 >/dev/null 2>&1; then break; fi
    sleep .1
  done
  tpm2_getrandom 1 >/dev/null
}
start_anchor
tpm2_nvdefine 0x1500016 -C o -s 8 -a 'authread|authwrite|nt=counter'
tpm2_nvincrement -C 0x1500016 0x1500016
module=$(dpkg -L libtpm2-pkcs11-1 | grep -E '/libtpm2_pkcs11\.so(\.[0-9]+)*$' | sed -n '1p')
test -f "$module"
# These random PINs exist only for the lifetime of this isolated test.
export FIXTURE_PIN=$(openssl rand -hex 12)
so=$(openssl rand -hex 12)
p11(){ pkcs11-tool --module "$module" --slot-index 0 "$@"; }
p11 --init-token --label sealedTrial --so-pin "$so"
p11 --init-pin --login --so-pin "$so" --pin "$FIXTURE_PIN"
p11 --login --pin "$FIXTURE_PIN" --list-objects
echo "TPM2 PKCS11 login and reopen OK"
printf 'directories.tokendir = %s/tokens\n' "$dir" > "$SOFTHSM2_CONF"
softhsm2-util --init-token --free --label sealedTrial --so-pin "$so" --pin "$FIXTURE_PIN"
export SEALED_TRIAL_PROVIDER="$bin/provider"
c++ -std=c++20 -Wall -Wextra -Werror -O2 -I/usr/include/softhsm "$src/provider.cpp" \
  -Wl,-rpath,/usr/lib/softhsm /usr/lib/softhsm/libsofthsm2.so -o "$SEALED_TRIAL_PROVIDER"
javac -d . "$src/TokenTrial.java"
java TokenTrial create
java TokenTrial open
tpm2_nvincrement -C 0x1500016 0x1500016
java TokenTrial stale
"$SEALED_TRIAL_PROVIDER" empty </dev/null
echo "PASS no token secret keys after version trial"

# The selected boundary gets no TPM shutdown. Reboot the same TPM at
# the other boundaries after an orderly TPM2_Shutdown. Retain the NV
# index, device policy and both stores throughout all seven restarts.
cuts=0
orderly=0
cycle_anchor(){
  local status=0
  if [[ $1 == "$boundary" ]]; then
    cuts=$((cuts+1))
  else
    tpm2_shutdown --clear
    orderly=$((orderly+1))
  fi
  kill -KILL "$pid"
  wait "$pid" 2>/dev/null || status=$?
  pid=''
  [[ $status == 137 ]]
  start_anchor
  p11 --login --pin "$FIXTURE_PIN" --list-objects >/dev/null
}
source "$src/restart_test.sh"
tpm2_nvdefine 0x1500017 -C o -s 8 -a 'authread|authwrite|nt=counter'
tpm2_nvincrement -C 0x1500017 0x1500017
javac -d . "$src/CustodyRestart.java"
restart_check swtpm
[[ $cuts == 1 && $orderly == 6 ]]
"$SEALED_TRIAL_PROVIDER" empty </dev/null
echo "PASS no token secret keys after restart trial, interrupted boundary $boundary"
