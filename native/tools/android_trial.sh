#!/usr/bin/env bash
# Use a dedicated emulator, AVD directory and adb server on a disposable runner.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$RUNNER_OS" == Linux && -e /dev/kvm ]] || exit 64
sdk="$ANDROID_HOME/cmdline-tools/latest/bin"
export PATH="$sdk:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
work=$(mktemp -d "$RUNNER_TEMP/sealed-android.XXXXXXXX")
export ANDROID_AVD_HOME="$work/avd" ANDROID_ADB_SERVER_PORT=5037 ADB_SERVER_SOCKET=tcp:localhost:5037
mkdir "$ANDROID_AVD_HOME"
serial=emulator-5562
pid=''
cleanup(){
  if [[ -n "$pid" ]]; then
    adb -s "$serial" emu kill >/dev/null 2>&1 || true
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  adb kill-server || true
  rm -rf "$work"
}
trap cleanup EXIT
(
  cd build/android-sim-provider
  export ANDROID_NDK_ROOT="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_ROOT:-$(ls -d "$ANDROID_HOME"/ndk/* | sort -V | tail -1)}}"
  export PATH="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
  perl Configure android-x86_64 -D__ANDROID_API__=26 no-shared no-tests no-docs
  make -j3 build_generated
  make -j3 libcrypto.a
  mkdir -p "$work/crypto"/{lib,include}
  cp -RL include/openssl "$work/crypto/include/"
  cp libcrypto.a "$work/crypto/lib/"
)
# Keep the shipping ABI and the qualification builds separate.
build/gradle-9.9.4/gradle-9.9.4/bin/gradle -p native/mobile/android --no-daemon \
  -PsealedAbi=x86_64 -PsealedOpensslDir="$work/crypto" -PsealedSqlcipherDir="$PWD/build/vault-dep" \
  :app:assembleDebug :app:assembleDebugAndroidTest
image='system-images;android-35;aosp_atd;x86_64'
# Use the runner's already accepted SDK terms. Never accept a license here.
sdkmanager --install emulator "$image" </dev/null
echo no | avdmanager create avd -n sealedTest -k "$image" --device pixel_6
adb start-server
emu=$(command -v emulator)
run=()
if [[ ! -w /dev/kvm ]]; then
  # The hosted runner authorizes non-interactive sudo only for its default
  # target. Drop privileges BEFORE starting the emulator. Never chmod KVM.
  kvm_gid=$(stat -c %g /dev/kvm)
  [[ $kvm_gid -gt 0 && $(stat -c %G /dev/kvm) == kvm ]] || exit 64
  run=(sudo -n setpriv --reuid="$(id -u)" --regid="$(id -g)" --groups="$kvm_gid" --no-new-privs -- \
    env -i "HOME=$HOME" "ANDROID_HOME=$ANDROID_HOME" "USER=$(id -un)" \
    "ANDROID_AVD_HOME=$ANDROID_AVD_HOME" "ADB_SERVER_SOCKET=$ADB_SERVER_SOCKET" "ANDROID_ADB_SERVER_PORT=5037" "PATH=$PATH")
fi
"${run[@]}" "$emu" -avd sealedTest -port 5562 -no-window -no-audio -no-snapshot \
  -no-boot-anim -gpu swiftshader_indirect -camera-back none -camera-front none \
  -accel on -no-metrics >"$work/log" 2>&1 &
pid=$!
device(){ timeout 30s adb -s "$serial" "$@"; }
for _ in {1..120}; do
  if ! kill -0 "$pid"; then tail -30 "$work/log";exit 1;fi
  if [[ "$(device shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; then break;fi
  sleep 2
done
if [[ "$(device shell getprop sys.boot_completed | tr -d '\r')" != 1 ]]; then
  tail -30 "$work/log" >&2
  exit 1
fi
source "$(dirname "$0")/android_radio.sh"
disable_trial_radio wifi wifi
disable_trial_radio data phone
enable_trial_airplane_mode
device shell input keyevent KEYCODE_WAKEUP
device shell wm dismiss-keyguard
apk=native/mobile/android/app/build/outputs/apk
device install "$apk/debug/app-debug.apk"
device install -t "$apk/androidTest/debug/app-debug-androidTest.apk"
require_trial_airplane_mode
timeout 120s adb -s "$serial" shell am instrument -w \
  app.sealed.mobile.test/app.sealed.mobile.OfflineQualification | tr -d '\r' | tee "$work/result"
grep -Fxq 'INSTRUMENTATION_RESULT: sealed=offline-android-ok' "$work/result"
grep -Fxq 'INSTRUMENTATION_CODE: -1' "$work/result"
if grep -Eq '^INSTRUMENTATION_RESULT: surface_avc=unavailable-(encode|decode)$' "$work/result"; then
  echo '::warning::AVC surface capability absent. No frame or hardware qualification.'
else
  grep -Eq '^INSTRUMENTATION_RESULT: surface_avc=frames-6 [^ ]+-(hw|sw) [^ ]+-(hw|sw)$' "$work/result"
fi
require_trial_airplane_mode
echo 'PASS offline trial with airplane mode confirmed before and after instrumentation'
