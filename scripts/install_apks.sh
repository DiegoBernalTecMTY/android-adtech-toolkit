#!/usr/bin/env bash
# T2.2 - Verify downloaded APKs and install them on the emulator WITHOUT launching them.
#
# Put each app's download in data/apks/<package>/ : a single .apk, split .apk files, or a
# bundle (.apkm from APKMirror, .xapk / .apks are zips of split APKs).
#
#   scripts/install_apks.sh [package ...]     (default: every folder in data/apks/)
#
# For each package:
#   1. unpack bundles, keep base + splits for arm64 (other-ABI splits dropped)
#   2. apksigner: every APK must verify and all must share ONE signing certificate
#   3. aapt2: package name must match the folder; read version + location permissions
#   4. adb install-multiple (no launch: first launch is part of the captured session)
#   5. record source, version, hashes, signer and permissions in data/apk_manifest.csv
#      and copy version / sha256 / permissions into data/apps.csv
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
BT="$ANDROID_SDK_ROOT/build-tools/35.0.0"
MANIFEST=data/apk_manifest.csv
[[ -f $MANIFEST ]] || echo "package,version_name,version_code,source_file,source_sha256,base_sha256,signer_sha256,play_stamp_sha256,n_apks,location_perms,installed_at" > $MANIFEST

pkgs=("$@"); [[ ${#pkgs[@]} -gt 0 ]] || pkgs=($(ls data/apks))
for PKG in "${pkgs[@]}"; do
  DIR="data/apks/$PKG"; echo "== $PKG"
  [[ -d $DIR ]] || { echo "   no folder $DIR - skipped"; continue; }
  WORK=$(mktemp -d)
  SRC=$(ls "$DIR" | sed -n 1p)
  for f in "$DIR"/*; do
    case "$f" in
      *.apkm|*.xapk|*.apks|*.zip) unzip -qo "$f" '*.apk' -d "$WORK" ;;
      *.apk) cp "$f" "$WORK/" ;;
    esac
  done
  # drop native-code splits for other CPUs (the emulator is arm64-v8a)
  find "$WORK" -name '*.apk' | grep -Ei 'config\.(armeabi|x86)' | xargs rm -f 2>/dev/null || true
  APKS=($(find "$WORK" -name '*.apk' | sort))
  [[ ${#APKS[@]} -gt 0 ]] || { echo "   no .apk found"; rm -rf "$WORK"; continue; }
  BASE=$(printf '%s\n' "${APKS[@]}" | grep -E '/base\.apk$' || true)
  if [[ -z $BASE ]]; then  # .xapk names the base after the package: take the APK that is not a split
    for a in "${APKS[@]}"; do
      if ! "$BT/aapt2" dump badging "$a" 2>/dev/null | grep -q "^split="; then BASE=$a; break; fi
    done
  fi

  # 2. signatures
  # Developer certificate ("Signer #1 ..." or, with key rotation, "Signer (minSdkVersion=..) ...").
  # The "Source Stamp Signer" line is Google Play's own stamp (added when Play delivers the
  # app), recorded separately as provenance evidence.
  SIGNERS=$(for a in "${APKS[@]}"; do
    out=$("$BT/apksigner" verify --print-certs "$a" 2>/dev/null) || { echo FAIL; continue; }
    echo "$out" | grep -v 'Source Stamp' | grep -m1 'certificate SHA-256 digest' | awk -F': ' '{print $2}'
  done | sort -u)
  if [[ $(echo "$SIGNERS" | wc -l | tr -d ' ') != 1 || -z $SIGNERS || $SIGNERS == FAIL ]]; then
    echo "   SIGNATURE CHECK FAILED (signers: $SIGNERS) - not installed"; rm -rf "$WORK"; continue
  fi
  STAMP=$("$BT/apksigner" verify --print-certs "$BASE" 2>/dev/null \
          | awk -F': ' '/Source Stamp Signer certificate SHA-256/{print $2}')
  STAMP=${STAMP:-none}

  # 3. identity, version, location permissions
  BADGE=$("$BT/aapt2" dump badging "$BASE")
  NAME=$(echo "$BADGE" | sed -n "s/^package: name='\([^']*\)'.*/\1/p")
  VNAME=$(echo "$BADGE" | sed -n "s/.*versionName='\([^']*\)'.*/\1/p" | head -1)
  VCODE=$(echo "$BADGE" | sed -n "s/.*versionCode='\([^']*\)'.*/\1/p" | head -1)
  [[ $NAME == "$PKG" ]] || { echo "   package is '$NAME', expected '$PKG' - not installed"; rm -rf "$WORK"; continue; }
  PERMS=$("$BT/aapt2" dump permissions "$BASE" | grep -oE 'ACCESS_(FINE|COARSE|BACKGROUND)_LOCATION' \
          | sed 's/ACCESS_//;s/_LOCATION//' | sort -u | paste -sd+ - || true)
  PERMS=${PERMS:-none}

  # 4. install (never launched here)
  adb install-multiple -r "${APKS[@]}" >/dev/null
  echo "   installed $VNAME ($VCODE), ${#APKS[@]} apk(s), location perms: $PERMS"
  echo "   signer $SIGNERS   play stamp: ${STAMP:0:16}"

  # 5. record
  SRC_SHA=$(shasum -a 256 "$DIR/$SRC" | cut -d' ' -f1)
  BASE_SHA=$(shasum -a 256 "$BASE" | cut -d' ' -f1)
  echo "$PKG,$VNAME,$VCODE,\"$SRC\",$SRC_SHA,$BASE_SHA,$SIGNERS,$STAMP,${#APKS[@]},$PERMS,$(date -u +%FT%TZ)" >> $MANIFEST
  .venv/bin/python - "$PKG" "$VNAME" "$BASE_SHA" "$PERMS" <<'PY'
import csv, sys
pkg, ver, sha, perms = sys.argv[1:]
rows = list(csv.DictReader(open("data/apps.csv")))
fields = list(rows[0].keys())
if "manifest_location_perms" not in fields:
    fields.insert(fields.index("version"), "manifest_location_perms")
for r in rows:
    r.setdefault("manifest_location_perms", "")
    if r["package"] == pkg:
        r.update(version=ver, apk_sha256=sha, manifest_location_perms=perms)
with open("data/apps.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)
PY
  rm -rf "$WORK"
done
echo "Next: check the apps are installed but never opened, then save the snapshot:"
echo "  adb emu avd snapshot save clean"
