# Headless Linux qualification sample

Source `a7b5e7e94d6e93c29c024f2d6201a6d9dfe8c0d1` on 31 December 2026. Debian 13.7 x86-64, GCC 14.2.0, OpenSSL 3.5.10 and Opus 1.5.2. Direct C++23 builds from the repository sources. No CMake or Apple frameworks were available. Single host, synthetic credentials, isolated research fixtures. The [exit table](checks.tsv) records each execution separately. The samples are local evidence only.

- [Terminal and research output](sessions.txt) starts with 20 synthetic audit-script decisions. The next block is a separate live Linux PTY run with the mandatory session flag. Startup, fresh pairing and text, storage residue and mode 0555 controls passed with 8,192 KiB locked-memory allowance and zero reported swap entries. No read-only mount, physical boot chain, transient-write audit or independent endpoint was observed.
- All 13 synthetic attestation boundaries were exercised, including refusal of every missing node. The signed fixtures use the project's internal encoding. No production P2 admission, hardware appraisal, actual radio, optical or acoustic path was demonstrated. Module C uses synthetic hardware. Module F's intentional single-flip experiment accepted 121 of 256 wrong results. Its test checks the model, whose error probability here is one half.
- [Five local UDP relay trials](relay.csv) delivered 19,750 of 19,750 expected copies across 2, 6, 25 and 50 slots. Highest row p95 was 46.674604 ms. One publisher and one host cannot demonstrate independent callers. [Voice trials](voice.txt) report aggregate virtual work for all slots in one process, 250 ticks per row, with deterministic 0% and 2% planned omissions. The first matrix and publisher comparison overlapped local compilation. The second matrix ran after those builds. At 50 slots it missed 20 ms on 249 of 250 clean ticks and 239 of 250 with planned omissions. Neither establishes per-device latency or real-time acceptance.
- The Linux quality exercise passed with real Opus, fragment reassembly, JPEG publication and 100 call teardown cycles. The Apple-only VideoToolbox test was unavailable. Do not use this result to clear that skip.

## Reproduction

Use a fresh checkout, an ordinary user, GNU Bash, static OpenSSL and its zlib and zstd link dependencies. Use a fresh build directory. For Opus put the original `opus.h`, `opus_defines.h` and `opus_types.h` from the [Xiph 1.5.2 include directory](https://github.com/xiph/opus/tree/ddbe48383984d56acd9e1ab6a090c54ca6b735a6/include) in `build/volatile/opus`. The matching runtime was already installed. Keep every test on synthetic data.

```bash
set -euo pipefail
umask 077
b="$PWD/build/volatile"
mkdir -p "$b"
mkdir "$b/synthetic"
export TMPDIR="$b/synthetic"
flags=(-std=c++23 -O2 -DNDEBUG -fno-omit-frame-pointer -fstack-protector-strong
       -ffunction-sections -fdata-sections -I native/include)
for f in crypto direct_session recovery volatile_terminal; do
  g++ "${flags[@]}" -c native/src/"$f".cpp -o "$b/$f.o"
done
g++ -Wl,--gc-sections -o "$b/sealed-volatile-terminal" \
  "$b"/{volatile_terminal,direct_session,recovery,crypto}.o -static -lcrypto -lz -lzstd -ldl -pthread
g++ -std=c++23 -O2 -DNDEBUG native/tests/volatile_terminal_test.cpp -o "$b/sealed-terminal-test" -lutil
bash native/tests/p1_volatile_audit_test.sh "$PWD/deploy/controlled/p1_volatile_audit.sh"
bash deploy/controlled/p1_volatile_audit.sh build/volatile --require-session

flags+=(-I native/apps/bridge -I "$b/opus" -DSEALED_HAVE_OPUS=1)
for f in media media_call; do
  g++ "${flags[@]}" -c native/src/"$f".cpp -o "$b/$f.o"
done
build_case() {
  local src=$1 out=$2
  shift 2
  g++ "${flags[@]}" "$@" native/"$src".cpp \
    "$b"/{direct_session,recovery,media,media_call,crypto}.o \
    -Wl,--gc-sections -lcrypto -l:libopus.so.0 -lutil -ldl -pthread -o "$b/$out"
}
for src in research/{attestation_verifier,modules_def,off_grid,mesh,ratchet_and_quantum}_test \
  tests/{media,media_call_e2e,media_playout,media_capacity,preview_lan,media_quality_acceptance}_test \
  research/media_relay/{voice,media_relay}_test; do
  build_case "$src" "${src##*/}"
done
(
  cd "$TMPDIR"
  for name in attestation_verifier modules_def off_grid mesh media media_playout \
      media_capacity preview_lan media_quality_acceptance; do
    "$b/${name}_test"
  done
  "$b/ratchet_and_quantum_test" ratchet-c1-run
  "$b/media_call_e2e_test" --csv media.csv
  "$b/media_relay_test" --self-test
  "$b/media_relay_test" --csv media-relay-1.csv
  guard=$(mktemp -d)
  echo keep > "$guard/sentinel"
  for i in 2 3 4 5; do
    "$b/media_relay_test" --work-dir "$guard" --csv "media-relay-$i.csv"
    grep -qx keep "$guard/sentinel"
  done
  "$b/voice_test"
  "$b/voice_test" --matrix
  "$b/voice_test" --publishers
)
```

The supplementary committee and recovery tests used the same objects. Compile their drivers with `-O1`, removing the Opus and bridge include flags and media definition. Run from a private scratch directory. Use a separate fixture binary for committee arithmetic. Never use its compile flag on a real participant.

```bash
flags=(-std=c++23 -O1 -DNDEBUG -fno-omit-frame-pointer -fstack-protector-strong
       -ffunction-sections -fdata-sections -I native/include)
build_case tests/standards_kat_test standards_kat_test -DSEALED_HAVE_MEDIA_KAT=1
"$b/standards_kat_test"
for n in device_credentials witness_model guardian_test access_structure_test \
  pq_recovery_compare_test committee_test fallback_test; do
  build_case "research/$n" "$n"
  (cd "$TMPDIR" && "$b/$n")
done
build_case research/committee_node committee_node
build_case research/committee_node committee_node_fixture -DSEALED_COMMITTEE_WHITEBOX_ORACLE=1
build_case research/committee_blackbox_test committee_blackbox_test
build_case research/committee_encrypted_transport_test committee_encrypted_transport_test
build_case research/committee_multiprocess_test committee_multiprocess_test -DSEALED_COMMITTEE_WHITEBOX_ORACLE=1
(
  cd "$TMPDIR"
  "$b/committee_blackbox_test" "$b/committee_node" committee-bb-run
  "$b/committee_encrypted_transport_test" "$b/committee_node"
  "$b/committee_multiprocess_test" "$b/committee_node_fixture" committee-mp-run
)
```

## Sanitizer limitation

Eight additional builds of the first five research fixtures plus media, media quality and playout used GCC with `-O0 -g0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer` on the drivers and all five supporting objects. Each default run exited 1 at LeakSanitizer teardown. An otherwise empty instrumented executable reproduced the same runtime failure. The additional `address-ub-only` diagnostic used the same binaries with `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1`. It cannot satisfy a leak check, the full native suite or a CI gate. The real P1 PTY session ran without instrumentation. No checked-in gate was changed.

```bash
printf '%s\n' 'int main(){return 0;}' > "$b/control.cpp"
g++ -std=c++23 -fsanitize=address,undefined -fno-sanitize-recover=all \
    -fno-omit-frame-pointer "$b/control.cpp" -o "$b/control"
LSAN_OPTIONS=verbosity=1:log_threads=1 "$b/control"
```

The minimal control reached its return statement. The runtime then reported `Could not attach to thread` with errno 1, `Failed suspending threads` and `LeakSanitizer has encountered a fatal error`. Retain this default failure in any comparison. Recheck with full instrumentation on a compatible host.
