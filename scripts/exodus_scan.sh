#!/usr/bin/env bash
# T2.3 - Static tracker scan of every app in data/apks/ with Exodus Privacy's own code.
#
# 1. Save the Exodus tracker signature list once (dated, so the scan is reproducible):
#      curl -s https://reports.exodus-privacy.eu.org/api/trackers -o config/exodus_trackers_$(date +%F).json
# 2. scripts/exodus_scan.sh [config/exodus_trackers_<date>.json]
#
# Runs the official exodusprivacy/exodus-standalone image (amd64; emulated on Apple silicon)
# with NO network, using scripts/exodus_scan_inner.py as the entry point.
# Output: results/exodus_trackers.json (full) and results/exodus_trackers.csv (one row per app x tracker).
set -euo pipefail
cd "$(dirname "$0")/.."
SIG="${1:-$(ls config/exodus_trackers_*.json 2>/dev/null | sort | tail -n1)}"
[[ -f $SIG ]] || { echo "No signature file. Download it first (see the header of this script)." >&2; exit 1; }
IMAGE=exodusprivacy/exodus-standalone:latest
mkdir -p results

docker run --rm --platform linux/amd64 --network none \
  -v "$PWD/data/apks:/apks:ro" -v "$PWD/$SIG:/sig/trackers.json:ro" \
  -v "$PWD/scripts/exodus_scan_inner.py:/scan.py:ro" -v "$PWD/results:/out" \
  --entrypoint python "$IMAGE" /scan.py 2> >(grep -vE "^dexdump [EW]" >&2)

.venv/bin/python - "$SIG" "$(docker image inspect $IMAGE --format '{{index .RepoDigests 0}}')" <<'PY'
import csv, hashlib, json, sys
sig, image = sys.argv[1:]
res = json.load(open("results/exodus_trackers.json"))
n_sig = len(json.load(open(sig))["trackers"])
with open("results/exodus_trackers.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["package", "tracker_id", "tracker", "website"])
    for pkg, r in res.items():
        for t in r["trackers"]:
            w.writerow([pkg, t["id"], t["name"], t["website"]])
print(f"\nsignatures: {sig} ({n_sig} trackers, sha256 {hashlib.sha256(open(sig,'rb').read()).hexdigest()[:16]})")
print(f"image: {image}")
print("-> results/exodus_trackers.json, results/exodus_trackers.csv")
PY
