#!/usr/bin/env bash
# Distribute only after reviewing the codec, models and platform notices.
set -euo pipefail
mkdir -p build/opus-source
curl --fail --silent --show-error --location --retry 3 --proto '=https' --proto-redir '=https' \
  https://downloads.xiph.org/releases/opus/opus-1.6.1.tar.gz -o build/opus.tar.gz
verify() {
  local digest
  if command -v sha256sum >/dev/null; then
    digest=$(sha256sum "$2")
  else
    digest=$(shasum -a 256 "$2")
  fi
  test "${digest%% *}" = "$1"
}
verify 6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1 build/opus.tar.gz
tar -xzf build/opus.tar.gz --strip-components=1 -C build/opus-source
verify 01e1167d54a096d123cf6dfbbeb19587278845c6481d2d66d545669846079551 build/opus-source/COPYING
test -s build/opus-source/dnn/dred_rdovae_dec_data.c
prefix="$PWD/build/opus-install"
args=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON)
# CMake 1.6.1 recognizes "aarch64" for direct binding but misses Darwin
# "arm64". Keep the header guards as well as the direct-dispatch macros.
if [[ $(uname -s) == Darwin && $(uname -m) == arm64 ]]; then
  # MAY_HAVE_NEON is also the *CMake* runtime-detection option. On Darwin
  # detection is unavailable. Supply only its C declaration guards and let
  # PRESUME_NEON select the implementation in each caller.
  args+=(-DCMAKE_OSX_ARCHITECTURES=arm64 -DOPUS_MAY_HAVE_NEON=OFF -DOPUS_PRESUME_NEON=ON
         "-DCMAKE_C_FLAGS:STRING=-DOPUS_ARM_MAY_HAVE_NEON -DOPUS_ARM_MAY_HAVE_NEON_INTR")
fi
if [[ ${RUNNER_OS:-} == Windows ]]; then
  prefix=$(cygpath -m "$prefix")
  args=(-A x64)
fi
cmake -S build/opus-source -B build/opus-build "${args[@]}" \
  -DBUILD_SHARED_LIBS=OFF -DOPUS_BUILD_SHARED_LIBRARY=OFF -DBUILD_TESTING=OFF \
  -DOPUS_BUILD_TESTING=OFF -DOPUS_BUILD_PROGRAMS=OFF -DOPUS_INSTALL_CMAKE_CONFIG_MODULE=ON \
  -DOPUS_DRED=ON -DOPUS_DEEP_PLC=ON -DCMAKE_INSTALL_LIBDIR=lib "-DCMAKE_INSTALL_PREFIX=$prefix"
cmake --build build/opus-build --config Release --parallel 3
cmake --install build/opus-build --config Release
