"""T2.3 - Runs INSIDE the official exodusprivacy/exodus-standalone container (see exodus_scan.sh).

Uses exodus-core's own StaticAnalysis (dexdump class listing + Exodus regex signatures),
with two changes to the wrapper only:
  * signatures come from a saved copy of the Exodus /api/trackers JSON (/sig/trackers.json)
    instead of a live download, so the scan is offline and reproducible;
  * split bundles (.apkm/.xapk/.apks) are unpacked and every APK that contains code
    (classes*.dex) is scanned; trackers are the union over those APKs.
Output: /out/exodus_trackers.json  {package: {"trackers": [...], "apks_scanned": [...]}}
"""
import gzip
import json
import logging
import os
import sys
import tempfile
import zipfile
from collections import namedtuple

from exodus_core.analysis.static_analysis import StaticAnalysis

logging.disable(logging.WARNING)
try:
    from loguru import logger  # androguard 4 logs through loguru
    logger.remove()
except ImportError:
    pass

SIG = json.load(open("/sig/trackers.json"))["trackers"]


class OfflineAnalysis(StaticAnalysis):
    def load_trackers_signatures(self):
        self.signatures = [namedtuple("tracker", t.keys())(*t.values()) for t in SIG.values()]
        self._compile_signatures()


def code_apks(path, tmp):
    """Yield (name, path) of every APK with dex code inside a download (single APK or bundle)."""
    if path.endswith(".apk"):
        with zipfile.ZipFile(path) as z:
            if any(n.startswith("classes") and n.endswith(".dex") for n in z.namelist()):
                yield os.path.basename(path), path
                return
    with zipfile.ZipFile(path) as z:  # a bundle: zip of APKs
        for n in z.namelist():
            if n.endswith(".apk"):
                out = z.extract(n, tmp)
                with zipfile.ZipFile(out) as inner:
                    if any(m.startswith("classes") and m.endswith(".dex") for m in inner.namelist()):
                        yield n, out


results = {}
for pkg in sorted(os.listdir("/apks")):
    d = os.path.join("/apks", pkg)
    if not os.path.isdir(d):  # e.g. macOS .DS_Store
        continue
    files = [f for f in sorted(os.listdir(d)) if f.endswith((".apk", ".apkm", ".xapk", ".apks"))]
    if not files:
        continue
    trackers, scanned, classes = {}, [], set()
    with tempfile.TemporaryDirectory() as tmp:
        for name, apk in code_apks(os.path.join(d, files[0]), tmp):
            a = OfflineAnalysis(apk)
            a.load_trackers_signatures()
            for t in a.detect_trackers():
                trackers[t.id] = {"id": t.id, "name": t.name, "website": getattr(t, "website", "")}
            classes.update(a.get_embedded_classes())  # cached by exodus-core, no second dexdump
            scanned.append(name)
    # Full class list, for the "unmatched namespaces" check (pipeline/namespaces.py)
    os.makedirs("/out/classes", exist_ok=True)
    with gzip.open(f"/out/classes/{pkg}.txt.gz", "wt") as fh:
        fh.write("\n".join(sorted(classes)))
    results[pkg] = {"source_file": files[0], "apks_scanned": scanned,
                    "trackers": sorted(trackers.values(), key=lambda t: t["name"].lower())}
    print(f"{pkg}: {len(trackers)} trackers ({len(scanned)} code APKs)", flush=True)

json.dump(results, open("/out/exodus_trackers.json", "w"), indent=2, ensure_ascii=False)
