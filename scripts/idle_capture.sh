#!/usr/bin/env bash
# T4.2 helper - Idle baseline: what the device sends with NO app opened.
#
#   scripts/idle_capture.sh [minutes]      (default 5)
#
# Same start state as a session (clean snapshot, canaries planted, proxy on), but no app is
# launched and nobody touches the screen. Writes data/raw/none_idle_<ts>.mitm (app = "none"), so the
# pipeline parses it like any session. Domains seen here are Android / Google Play services
# background traffic; the domain map labels them "system" unless an app's own SDK also uses them.
{
set -euo pipefail
cd "$(dirname "$0")/.."
MIN="${1:-5}"
TS=$(date +%Y%m%dT%H%M%S)
OUT="data/raw/none_idle_${TS}.mitm"
MITMDUMP="${MITMDUMP:-.venv/bin/mitmdump}"

adb emu avd snapshot load clean >/dev/null; adb wait-for-device
PLANT=$(.venv/bin/python -c 'import yaml;print(yaml.safe_load(open("config/canaries.yaml"))["location"]["plant"])')
for _ in 1 2 3; do adb emu geo fix $PLANT >/dev/null; sleep 1; done
read -r BATT BRIGHT VOL ACC < <(.venv/bin/python -c '
import yaml; d = yaml.safe_load(open("config/canaries.yaml"))["device_state"]
print(d["battery"], d["brightness"], d["volume"], ":".join(str(a) for a in d["acceleration"]))')
adb emu power ac off >/dev/null; adb emu power status discharging >/dev/null
adb emu power capacity "$BATT" >/dev/null
adb shell settings put system screen_brightness_mode 0
adb shell settings put system screen_brightness "$BRIGHT"
adb shell cmd media_session volume --stream 3 --set "$VOL" >/dev/null 2>&1 || true
adb emu sensor set acceleration "$ACC" >/dev/null
adb shell settings put global http_proxy 10.0.2.2:8080

"$MITMDUMP" --set flow_detail=0 --listen-port 8080 -w "$OUT" > "${OUT%.mitm}.mitm.log" 2>&1 &
MPID=$!
trap 'kill $MPID 2>/dev/null || true' EXIT
echo ">> Idle capture (no app) for $MIN min -> $OUT"
sleep $((MIN * 60))
kill $MPID; wait $MPID 2>/dev/null || true; trap - EXIT
echo "none,idle,$TS,$(basename "$OUT"),n,y,n,\"idle baseline: no app launched, screen untouched, ${MIN} min\"" >> data/sessions.csv
echo ">> Saved $OUT ($(du -h "$OUT" | cut -f1)); logged in data/sessions.csv"
exit 0
}
