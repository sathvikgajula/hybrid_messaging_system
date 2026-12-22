# Replaying the December 21 evidence

The additional [peer pin samples](peer-pin-macos-arm64.csv) capture schema 8 operations. Their [fixture, sampling method and limitations](../../../docs/v2/IDENTITY_GATE.md#reproduction) are separate from the earlier handover snapshot and its hashes.

[Environment, commands and limitations](../../../docs/v3/HANDOVER_2026-12-21.md) · [media definitions](../../../docs/MEDIA_QUALITY_ACCEPTANCE.md) · [capacity model](../../../docs/TRANSPORT_QOS.md)

The data are synthetic. `test-results.csv` preserves per-test CTest status and elapsed time, including all ten repeated failures. `primitive.csv.gz` has individual wall-clock primitive observations. `d2b.csv` and `media.csv` contain harness summaries. Group samples are independent invocations of the pinned adapter. The three network-free CSVs report deterministic packet counts or simulated timing. Hex digests cover the exact captured bytes. `build-inputs.sha256` is relative to the repository root. `local-package.sha256` is relative to one uncommitted local ad hoc package. Neither is a signing manifest.

`sealed-media-playout-test` prints two CSV sections. Lines 1–2 form the candidate comparison, with the source column added. Lines 3 onward are `audio-matrix.csv`. The old implementation fails the new acceptance check after printing counts. Use the following parent-only sender/receiver fixture with the same already-built media/crypto dependencies. It extracts two files for comparison without a second checkout. On macOS, set `OPENSSL_ROOT_DIR` to the verified 3.5.10 prefix and make Opus available via pkg-config.

```sh
set -e
base=5db8350be50fae01f7fc782d709c3f1573880d1a
D=$(mktemp -d build/sealed-1221/replay.XXXXXX)
mkdir -p "$D/sealed"
git show "$base:native/src/media_call.cpp" > "$D/media_call.cpp"
git show "$base:native/include/sealed/media_call.hpp" > "$D/sealed/media_call.hpp"
sed '/^using Action =/,$d' native/tests/media_playout_test.cpp > "$D/control.cpp"
echo '} int main() try { clean_run(); return 0; } catch (const std::exception& e) { std::cerr << e.what() << "\n"; return 1; }' >> "$D/control.cpp"
c++ -std=c++23 -O3 -DNDEBUG -DSEALED_HAVE_OPUS=1 -I"$D" -Inative/include \
  -I"$OPENSSL_ROOT_DIR/include" $(pkg-config --cflags opus) \
  "$D/control.cpp" "$D/media_call.cpp" build/v3-work/libsealed-media.a \
  build/v3-work/libsealed-crypto.a "$OPENSSL_ROOT_DIR/lib/libcrypto.dylib" \
  $(pkg-config --libs opus) -o "$D/control"
if "$D/control" > "$D/output.csv"; then echo "expected regression missing"; exit 1; fi
cat "$D/output.csv"
sed -n '1s/^source,//p;2s/^5db8350,//p' native/bench/2026-12-21/audio-feedback.csv > "$D/expected.csv"
cmp "$D/output.csv" "$D/expected.csv"
```

For `capacity.csv` use the first line plus all eight output rows of `sealed-media-capacity-test`. Opus versions can change encoded sizes. For `group-scale.csv` prepend the invocation index to the nine columns from `sealed-mls-trial`. The historical source names the final duration remove, which includes processing and the post-removal test. The file run retained the first seven stage lines, omitting the fixed success label. Use a new empty work directory for every file trial, since the harness owns its scratch path. Timing results vary between launches.
