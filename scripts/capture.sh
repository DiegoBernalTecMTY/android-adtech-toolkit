#!/usr/bin/env bash
# T3.1 - Record one standardized session.
#
# Usage: scripts/capture.sh <package> <condition> [snapshot]
#   condition: baseline | noloc | nogaid | pregrant
#     pregrant = location pre-granted before launch (only for apps that declare it but never ask;
#                a capability test, not a typical-user session)
#   snapshot : emulator snapshot to restore first (default: clean; "-" to skip)
#   FRIDA=1  : launch the app under Frida with scripts/frida/hooks.js (log: <capture>.frida.jsonl)
#
# Writes data/raw/<package>_<condition>_<YYYYmmddTHHMMSS>.mitm (traffic) and .device.txt (OS access
# evidence: AppOps, sensor listeners, granted permissions), and appends to data/sessions.csv.
# Plants the location and device-state canaries from config/canaries.yaml first.
# The whole script is one { } block so bash parses it fully before running: editing this file
# during a session cannot break the session in progress.
{
set -euo pipefail
cd "$(dirname "$0")/.."
PKG="${1:?package name}"; COND="${2:?condition: baseline|noloc|nogaid|pregrant}"; SNAP="${3:-clean}"
[[ "$COND" =~ ^(baseline|noloc|nogaid|pregrant)$ ]] || { echo "bad condition: $COND" >&2; exit 1; }
[[ "$PKG" != *_* ]] || { echo "package name must not contain '_'" >&2; exit 1; }
TS=$(date +%Y%m%dT%H%M%S)
OUT="data/raw/${PKG}_${COND}_${TS}.mitm"
MITMDUMP="${MITMDUMP:-.venv/bin/mitmdump}"
FRIDA="${FRIDA:-0}"
FRIDA_SERVER="tools/frida-server-$(.venv/bin/frida --version)-android-arm64"
mkdir -p data/raw

if [[ "$SNAP" != "-" ]]; then
  echo ">> Restoring snapshot '$SNAP'"; adb emu avd snapshot load "$SNAP" >/dev/null; adb wait-for-device
fi

# Re-plant the canary location (exact args recorded in config, see methodology).
PLANT=$(.venv/bin/python -c 'import yaml;print(yaml.safe_load(open("config/canaries.yaml"))["location"]["plant"])')
for _ in 1 2 3; do adb emu geo fix $PLANT >/dev/null; sleep 1; done
echo ">> Location planted (geo fix $PLANT)"

# Device-state canaries (config/canaries.yaml: device_state). Unplugged + discharging is the
# realistic state; the values themselves are what the detector looks for in the traffic.
read -r BATT BRIGHT VOL ACC < <(.venv/bin/python -c '
import yaml; d = yaml.safe_load(open("config/canaries.yaml"))["device_state"]
print(d["battery"], d["brightness"], d["volume"], ":".join(str(a) for a in d["acceleration"]))')
adb emu power ac off >/dev/null; adb emu power status discharging >/dev/null
adb emu power capacity "$BATT" >/dev/null
adb shell settings put system screen_brightness_mode 0
adb shell settings put system screen_brightness "$BRIGHT"
adb shell cmd media_session volume --stream 3 --set "$VOL" >/dev/null 2>&1
adb emu sensor set acceleration "$ACC" >/dev/null
echo ">> Device state planted (battery $BATT%, brightness $BRIGHT/255, volume $VOL, accel $ACC)"

# The app must have a phone launcher screen (a TV-only build, for example, has none).
adb shell cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "$PKG" | grep -q / || {
  echo "!! $PKG has no phone launcher activity (wrong build installed? e.g. Android TV variant). Nothing captured." >&2; exit 1; }

echo ">> Capturing to $OUT"
adb shell settings put global http_proxy 10.0.2.2:8080   # in case it was switched off
# Log kept next to the capture: "Client TLS handshake failed" lines = connections an app/SDK
# refused because of our CA (pinning); those requests never appear in the .mitm.
"$MITMDUMP" --set flow_detail=0 --listen-port 8080 -w "$OUT" > "${OUT%.mitm}.mitm.log" 2>&1 &
MPID=$!
trap 'kill $MPID 2>/dev/null || true' EXIT
sleep 2

if [[ "$COND" == pregrant ]]; then
  # Fails (and aborts the session) if the manifest does not declare the permission.
  adb shell pm grant "$PKG" android.permission.ACCESS_FINE_LOCATION
  adb shell pm grant "$PKG" android.permission.ACCESS_COARSE_LOCATION
  echo ">> Location pre-granted (pregrant)"
fi

if [[ "$FRIDA" == 1 ]]; then
  # The snapshot has no frida-server: push and start it (as root) every session. The CLI exits
  # when its stdin closes, so it is fed from an endless sleep loop and killed at the end.
  [[ -f "$FRIDA_SERVER" ]] || { echo "missing $FRIDA_SERVER (see methodology: Frida)" >&2; exit 1; }
  adb root >/dev/null; adb wait-for-device
  adb push "$FRIDA_SERVER" /data/local/tmp/frida-server >/dev/null
  adb shell chmod 755 /data/local/tmp/frida-server
  adb shell 'pkill frida-server; nohup /data/local/tmp/frida-server >/dev/null 2>&1 &'
  sleep 2
  FLOG="${OUT%.mitm}.frida.jsonl"
  # Keeps frida's stdin open; it never writes, so it never gets SIGPIPE: killed explicitly below.
  ( while :; do sleep 60; done ) > >(.venv/bin/frida -U -f "$PKG" -l scripts/frida/hooks.js -o "$FLOG" > "${FLOG%.jsonl}.out" 2>&1) &
  FEEDPID=$!
  sleep 8
  echo ">> Launched under Frida (hooks: cipher, location, gaid, android_id, pinning) -> $FLOG"
  grep '"_failed"' "$FLOG" 2>/dev/null | sed 's/^/   hook not installed (yet): /' | cut -c1-140 || true
else
  adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 \
    || { echo "!! could not launch $PKG (monkey failed)" >&2; exit 1; }
fi

# Sensor listeners: dumpsys sensorservice keeps a short ring buffer of registrations that
# names the listener's code package (i.e. the SDK). Sample it during the session.
APP_UID=$(adb shell dumpsys package "$PKG" | grep -m1 -oE 'userId=[0-9]+' | cut -d= -f2)
# Same loop: a screenshot every 20 s (<capture>.shots/HHMMSS.png) to see which ads were shown
# and match them to ad requests by time. Emulator screen only; stays in gitignored data/raw.
EVID="${OUT%.mitm}.device.txt"; SENS_TMP=$(mktemp); SHOTS="${OUT%.mitm}.shots"; mkdir -p "$SHOTS"
( while true; do
    # "|| true": with set -e a grep that finds nothing would end this loop (and the screenshots)
    adb shell dumpsys sensorservice 2>/dev/null | grep "uid=$APP_UID" >> "$SENS_TMP" || true
    adb exec-out screencap -p > "$SHOTS/$(date +%H%M%S).png" 2>/dev/null || true
    sleep 20
  done ) &
SPID=$!
trap 'kill $MPID $SPID ${FEEDPID:-} 2>/dev/null || true; pkill -f "frida -U -f $PKG" 2>/dev/null || true' EXIT
cat <<MSG
>> $PKG launched. Follow the scripted path in docs/methodology.md for 5 minutes.
   Grant permissions as a normal user would ($COND). Accept rewarded ads when offered (watch to the end);
   close other ads with X. Never tap the ad itself or its Install button.
MSG
for i in 5 4 3 2 1; do echo "   ~${i} min left"; sleep 60; done
read -r -p ">> Time is up. Press Enter to close the app and stop the capture... "

# Access evidence: what the OS recorded this app doing (AppOps = permission-guarded data such
# as location, camera, microphone, contacts, clipboard), the sensor listeners seen during the
# session, and the runtime permissions it ended up with.
kill $SPID 2>/dev/null || true
adb shell dumpsys sensorservice 2>/dev/null | grep "uid=$APP_UID" >> "$SENS_TMP" || true
{
  echo "# session $PKG $COND $TS uid=$APP_UID"
  echo "## appops"; adb shell dumpsys appops --package "$PKG"
  echo "## sensor_registrations"; sort -u "$SENS_TMP"
  echo "## sensor_list"; adb shell dumpsys sensorservice | sed -n '/^Sensor List:/,/^Fusion States:/p' | grep -E '^(0x[0-9a-f]+|0+)\)' | cut -d'|' -f1
  echo "## granted_permissions"; adb shell dumpsys package "$PKG" | grep -E "permission.*granted=true" | sed 's/^ *//' | sort -u
} > "$EVID"
rm -f "$SENS_TMP"

if [[ "$FRIDA" == 1 ]]; then
  kill "$FEEDPID" 2>/dev/null || true
  pkill -f "frida -U -f $PKG" 2>/dev/null || true
  adb shell pkill frida-server 2>/dev/null || true
fi
adb shell am force-stop "$PKG"
sleep 3
kill $MPID; wait $MPID 2>/dev/null || true; trap - EXIT

LOC=$(adb shell dumpsys package "$PKG" | grep -q 'ACCESS_FINE_LOCATION: granted=true' && echo y || echo n)
if [[ "$FRIDA" == 1 ]]; then FRIDA=y; else read -r -p "Frida used? (y/n) " FRIDA; fi
read -r -p "Rewarded ads watched (number): " NREW
read -r -p "Issues observed (pinning, crash, no ads...; blank if none): " ISSUES
ISSUES="rewarded=${NREW:-0}${ISSUES:+; $ISSUES}"
GAID_ON=$([[ "$COND" == nogaid ]] && echo n || echo y)
echo "$PKG,$COND,$TS,$(basename "$OUT"),$LOC,$GAID_ON,$FRIDA,\"${ISSUES//\"/\'}\"" >> data/sessions.csv
NTLS=$(grep -c "TLS handshake failed" "${OUT%.mitm}.mitm.log" || true)
echo ">> Saved $OUT ($(du -h "$OUT" | cut -f1)), $EVID and $(ls "$SHOTS" | wc -l | tr -d ' ') screenshots; logged in data/sessions.csv"
echo ">> TLS handshakes refused by the client: $NTLS (see ${OUT%.mitm}.mitm.log)"
if [[ "$FRIDA" == y && -n "${FLOG:-}" ]]; then
  echo ">> Frida events: $(grep -vc '"hook":"_' "$FLOG" 2>/dev/null || echo 0) (see $FLOG)"
fi
exit 0
}
