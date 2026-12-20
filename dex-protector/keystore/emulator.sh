#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
api="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
if [[ "$api" -ge 31 && "$api" -le 34 && "${GITHUB_ACTIONS:-}" == true && "$(adb -e get-serialno)" == emulator-* ]]; then
  # Android 12–14 requires a secure lock for unlocked-device keys. Disposable AVD only.
  adb -e shell svc power stayon true
  adb -e shell locksettings set-pin "$(shuf -i 100000-999999 -n 1)" >/dev/null
fi
trap 'adb logcat -d -s KeyLatency:I > keystore/build/latency.log' EXIT
./gradlew :keystore:connectedDebugAndroidTest --stacktrace
if (( api < 23 )); then
  echo "API $api: checked unsupported behavior. AndroidKeyStore lifecycle requires API 23."
  exit 0
fi
adb install -r keystore/build/outputs/apk/androidTest/debug/keystore-debug-androidTest.apk
for phase in write read; do
  adb shell am force-stop com.parallax.keystore.test
  adb shell am instrument -w -e class 'com.parallax.keystore.LifecycleTest#restart' \
    -e phase "$phase" com.parallax.keystore.test/androidx.test.runner.AndroidJUnitRunner \
    | tee "keystore/build/restart-$phase.log"
  grep -Fq 'OK (1 test)' "keystore/build/restart-$phase.log"
done
