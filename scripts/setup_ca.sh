#!/usr/bin/env bash
# T1.2 - Install the mitmproxy CA as a *system* certificate and point the emulator at mitmproxy.
#
# Uses a tmpfs overlay on /system/etc/security/cacerts (works on API 29-33 "Google APIs"
# images with `adb root`, no -writable-system/remount needed). The overlay does not survive
# a cold boot, so run this, then save the emulator snapshot ("clean") so restores keep it.
#
# Usage: scripts/setup_ca.sh [proxy_port]     (run mitmproxy/mitmdump once first to create the CA)
set -euo pipefail
PORT="${1:-8080}"
CA="$HOME/.mitmproxy/mitmproxy-ca-cert.pem"
[[ -f "$CA" ]] || { echo "No CA at $CA - run 'mitmdump' once to generate it." >&2; exit 1; }

HASH=$(openssl x509 -inform PEM -subject_hash_old -in "$CA" | head -1)
TMP=$(mktemp -d); cp "$CA" "$TMP/$HASH.0"

adb root >/dev/null; adb wait-for-device
SDK=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
if (( SDK >= 34 )); then
  echo "API $SDK: system CAs live in the APEX module; use an API <=33 image (see PRD)." >&2; exit 1
fi

adb push "$TMP/$HASH.0" /data/local/tmp/ >/dev/null
# Copy the SELinux label from the real CA folder (API 33: system_security_cacerts_file);
# with SELinux enforcing, a wrongly labelled cert is ignored.
adb shell <<SH
set -e
D=/system/etc/security/cacerts
CTX=\$(ls -Zd \$D | cut -d' ' -f1)
if ! mount | grep -q " \$D type tmpfs"; then
  rm -rf /data/local/tmp/cacerts && mkdir -p /data/local/tmp/cacerts
  cp \$D/* /data/local/tmp/cacerts/
  mount -t tmpfs tmpfs \$D
  cp /data/local/tmp/cacerts/* \$D/
fi
cp /data/local/tmp/$HASH.0 \$D/
chown root:root \$D \$D/*
chmod 755 \$D && chmod 644 \$D/*
chcon "\$CTX" \$D \$D/*
echo "label: \$CTX  certs: \$(ls \$D | wc -l)"
SH

# 10.0.2.2 is the host's loopback as seen from the emulator.
adb shell settings put global http_proxy "10.0.2.2:$PORT"
rm -rf "$TMP"
echo "Installed $HASH.0 as system CA; proxy -> 10.0.2.2:$PORT"
echo "Verify: Settings > Security > Trusted credentials > System shows 'mitmproxy',"
echo "and https://example.com in the emulator browser appears decrypted in mitmproxy."
