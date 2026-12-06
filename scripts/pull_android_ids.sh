#!/usr/bin/env bash
# Save each app's own Android ID (SSAID, per signing key since Android 8) to
# config/android_ids.yaml (gitignored). Run AFTER capture sessions: an app's entry only
# exists once it has asked for its Android ID.
set -euo pipefail
cd "$(dirname "$0")/.."
adb root >/dev/null; adb wait-for-device
adb shell 'abx2xml /data/system/users/0/settings_ssaid.xml -' \
  | grep -oE 'value="[0-9a-f]{16}" package="[^"]+"' \
  | sed -E 's/value="([0-9a-f]+)" package="([^"]+)"/"\2": "\1"/' \
  | sort > config/android_ids.yaml
echo "$(wc -l < config/android_ids.yaml | tr -d ' ') per-app Android IDs -> config/android_ids.yaml"
