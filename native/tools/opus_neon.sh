#!/usr/bin/env bash
# Inspect live caller references and linked definitions. Archive membership
# alone says nothing about whether Opus dispatches to the vector kernels.
set -euo pipefail
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]]
bin=${1:?expected unstripped voice executable}
xcrun lipo -verify_arch arm64 "$bin"
root=build/opus-build/CMakeFiles/opus.dir
for kernel in silk_NSQ_del_dec_neon celt_pitch_xcorr_float_neon compute_linear_neon; do
  case "$kernel" in
    silk*) obj=silk/float/wrappers_FLP.c.o ;;
    celt*) obj=celt/celt_lpc.c.o ;;
    compute*) obj=dnn/nnet.c.o ;;
  esac
  xcrun nm -u "$root/$obj" | grep -E "(^|[[:space:]])_${kernel}$"
  xcrun nm "$bin" | grep -E "[[:space:]][Tt][[:space:]]_${kernel}$"
done
shasum -a 256 "$bin" build/opus-install/lib/libopus.a
