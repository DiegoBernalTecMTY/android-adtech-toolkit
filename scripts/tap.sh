#!/usr/bin/env bash
# Tap the first on-screen element whose text matches (case-insensitive regex). Usage: scripts/tap.sh "skip|no thanks"
set -euo pipefail
B=$(adb exec-out uiautomator dump /dev/tty 2>/dev/null | tr '>' '\n' | grep -iE "text=\"($1)\"" | head -1 | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | grep -oE '[0-9]+' | tr '\n' ' ')
[[ -n "$B" ]] || { echo "no element matching: $1" >&2; exit 1; }
read -r X1 Y1 X2 Y2 <<<"$B"; adb shell input tap $(( (X1+X2)/2 )) $(( (Y1+Y2)/2 )); echo "tapped '$1'"
