#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail
# Do not accidentally pick a stale or unrelated APK from the build tree.
mapfile -t apks < <(find "$1/unittest/androidnative/android-build/build/outputs/apk" -type f -name '*.apk')
if (( ${#apks[@]} != 1 )); then
  printf 'Expected exactly one smoke-test APK, found %s\n' "${#apks[@]}" >&2
  printf '%s\n' "${apks[@]}" >&2
  exit 1
fi
apk=${apks[0]}
# Qt's Release packaging target produces an unsigned APK. Use an ephemeral
# test certificate, never a release signing key, and align before signing.
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:?Android SDK is required}}
build_tools=
while IFS= read -r candidate; do
  if [[ -x "$candidate/apksigner" && -x "$candidate/zipalign" ]]; then
    build_tools=$candidate
    break
  fi
done < <(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -Vr)
test -n "$build_tools"
if ! "$build_tools/apksigner" verify "$apk"; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  keytool -genkeypair -noprompt -keystore "$tmp/test.p12" -storetype PKCS12 \
    -storepass android -keypass android -alias qca-test -keyalg RSA -keysize 2048 \
    -validity 365 -dname 'CN=QCA Android smoke test'
  "$build_tools/zipalign" -f -p 4 "$apk" "$tmp/aligned.apk"
  "$build_tools/apksigner" sign --ks "$tmp/test.p12" --ks-key-alias qca-test \
    --ks-pass pass:android --key-pass pass:android --out "$tmp/signed.apk" "$tmp/aligned.apk"
  apk=$tmp/signed.apk
fi
"$build_tools/apksigner" verify "$apk"
# Verify the test APK really has no separately deployed OpenSSL library.
if unzip -Z1 "$apk" | grep -E '(^|/)(libcrypto|libssl|lib.*qca.ossl)[^/]*\.so$'; then
  echo "Unexpected OpenSSL library in native-only APK" >&2
  exit 1
fi
adb install -r "$apk"
adb logcat -c
adb shell am start -W -n org.qtproject.qca.native_test/org.qtproject.qt.android.bindings.QtActivity
for i in $(seq 1 60); do
  if adb logcat -d > android-native.log; then
    :
  else
    status=$?
    echo "ADB logcat failed (exit $status, poll $i/60)" >&2
    adb devices -l >&2 || true
    sleep 2
    continue
  fi
  if grep -q QCA_ANDROID_NATIVE_FAIL android-native.log; then
    cat android-native.log
    exit 1
  fi
  if grep -q QCA_ANDROID_NATIVE_PASS android-native.log; then
    grep -E 'QCA_ANDROID_NATIVE_(PASS|HASH_37B_NS|AES_NS)' android-native.log
    exit 0
  fi
  sleep 2
done
cat android-native.log
echo "Android native smoke test did not report success" >&2
exit 1
