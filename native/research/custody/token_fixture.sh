#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ ${SEALED_TEST_TOKEN:-} == isolated && $EUID != 0 && ! -e /dev/tpm0 && ! -e /dev/tpmrm0 ]]
[[ $(ip -o link | wc -l) == 1 && -z $(ip route show default) ]]
src=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /dev/shm/sealed-token.XXXXXXXX)
pid=''
cleanup(){
  if [[ -n "$pid" ]]; then kill "$pid" || true;wait "$pid" || true;fi
  rm -rf -- "$dir"
}
trap cleanup EXIT
cd "$dir"
export HOME="$dir" TPM2_PKCS11_STORE="$dir/p11" SOFTHSM2_CONF="$dir/softhsm2.conf"
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321" TPM2_PKCS11_TCTI="swtpm:host=127.0.0.1,port=2321"
mkdir state p11 tokens
swtpm socket --tpm2 --tpmstate dir="$dir/state" --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 \
  --server type=tcp,port=2321,bindaddr=127.0.0.1 --flags not-need-init,startup-clear &
pid=$!
for _ in {1..40}; do if tpm2_getrandom 1 >/dev/null 2>&1;then break;fi;sleep .1;done
kill -0 "$pid"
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
cat > softhsm.cfg <<'END'
name=SealedTest
library=/usr/lib/softhsm/libsofthsm2.so
slotListIndex=0
attributes(generate, CKO_SECRET_KEY, CKK_AES) = {
  CKA_TOKEN = false
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
  CKA_ENCRYPT = true
  CKA_DECRYPT = true
}
END
javac -d . "$src/TokenTrial.java"
java TokenTrial create
java TokenTrial open
tpm2_nvincrement -C 0x1500016 0x1500016
java TokenTrial stale
