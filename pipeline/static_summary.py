"""T2.3 - One row per app joining the three static evidence layers:
   declared (Play Data safety) | manifest location permissions | embedded tracker SDKs (Exodus).

    python -m pipeline.static_summary [config/exodus_trackers_<date>.json]

Reads data/apps.csv and results/exodus_trackers.json; writes results/static_summary.csv.
Tracker categories come from the Exodus signature file (e.g. Advertisement, Analytics, Location).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd


def main(argv: list[str]) -> None:
    sig_path = argv[1] if len(argv) > 1 else sorted(Path("config").glob("exodus_trackers_*.json"))[-1]
    sigs = json.load(open(sig_path))["trackers"]
    cats = {int(v["id"]): v.get("categories") or [] for v in sigs.values()}
    scan = json.load(open("results/exodus_trackers.json"))
    apps = pd.read_csv("data/apps.csv")
    apps = apps[apps.role == "sample"]

    rows = []
    for a in apps.itertuples():
        trackers = scan.get(a.package, {}).get("trackers", [])
        by_cat = lambda c: sorted(t["name"] for t in trackers if c in cats.get(int(t["id"]), []))
        rows.append({
            "id": a.id, "package": a.package, "app": a.app_title, "expects_location": a.expects_location,
            "declared_location_shared": a.declared_location_shared,
            "declared_device_ids_shared": a.declared_device_ids_shared,
            "manifest_location_perms": a.manifest_location_perms,
            "n_trackers": len(trackers),
            "n_ads": len(by_cat("Advertisement")),
            "n_analytics": len(by_cat("Analytics")),
            "location_trackers": "; ".join(by_cat("Location")),
            "ad_trackers": "; ".join(by_cat("Advertisement")),
            "all_trackers": "; ".join(t["name"] for t in trackers),
        })
    out = pd.DataFrame(rows)
    Path("results").mkdir(exist_ok=True)
    out.to_csv("results/static_summary.csv", index=False)
    print(out[["id", "app", "manifest_location_perms", "n_trackers", "n_ads", "n_analytics",
               "location_trackers"]].to_string(index=False))
    print("-> results/static_summary.csv")


if __name__ == "__main__":
    main(sys.argv)
