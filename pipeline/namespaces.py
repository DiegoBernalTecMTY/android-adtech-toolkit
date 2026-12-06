"""T2.3b - Code namespaces that match NO Exodus signature (SDKs the 2023 database may miss).

    python -m pipeline.namespaces [config/exodus_trackers_<date>.json]

Input: results/classes/<package>.txt.gz (class lists saved by scripts/exodus_scan.sh).
Each class is reduced to a namespace (2 package levels, 3 for big umbrella prefixes such as
com/google or com/facebook). A namespace counts as "matched" if any of its classes matches an
Exodus code signature (same re.search as exodus-core). Platform/language libraries, the app's
own package and obfuscated names are dropped. Output: results/unmatched_namespaces.csv, to be
reviewed by hand (most entries are ordinary libraries such as okhttp; the point is to spot ad,
analytics or location SDKs that Exodus does not know).
"""
from __future__ import annotations

import gzip
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import pandas as pd

PLATFORM = ("android/", "androidx/", "java/", "javax/", "kotlin/", "kotlinx/", "dalvik/", "sun/",
            "org/json/", "org/intellij/", "org/jetbrains/", "org/w3c/", "org/xml/", "j$/")
UMBRELLA = {"com/google", "com/android", "com/facebook", "com/github", "io/github", "com/huawei",
            "com/amazon", "com/microsoft", "org/apache", "com/squareup", "io/reactivex", "com/samsung"}


def namespace(cls: str) -> str | None:
    parts = cls.split("/")
    if len(parts) < 3 or any(len(p) <= 2 for p in parts[:2]) and parts[0] not in ("io", "com", "org", "net", "me", "co"):
        return None
    if len(parts[1]) <= 2:  # com/a/b... = obfuscated
        return None
    two = "/".join(parts[:2])
    return "/".join(parts[:3]) if two in UMBRELLA and len(parts) > 3 else two


def main(argv: list[str]) -> None:
    sig_path = argv[1] if len(argv) > 1 else sorted(Path("config").glob("exodus_trackers_*.json"))[-1]
    sigs = [t["code_signature"] for t in json.load(open(sig_path))["trackers"].values()
            if t.get("code_signature") and len(t["code_signature"]) > 3]  # exodus-core skips <=3 too
    any_sig = re.compile("|".join(f"(?:{s})" for s in sigs))

    ns_classes: dict[tuple[str, str], int] = defaultdict(int)
    ns_matched: dict[tuple[str, str], bool] = defaultdict(bool)
    for f in sorted(Path("results/classes").glob("*.txt.gz")):
        pkg = f.name.removesuffix(".txt.gz")
        own = pkg.replace(".", "/")
        own2 = "/".join(own.split("/")[:2])
        for cls in gzip.open(f, "rt").read().splitlines():
            if cls.startswith(PLATFORM) or cls.startswith(own) or cls.startswith(own2 + "/"):
                continue
            ns = namespace(cls)
            if ns is None:
                continue
            key = (pkg, ns)
            ns_classes[key] += 1
            if not ns_matched[key] and any_sig.search(cls):
                ns_matched[key] = True

    rows = [{"package": p, "namespace": ns.replace("/", "."), "classes": n}
            for (p, ns), n in ns_classes.items() if not ns_matched[(p, ns)]]
    df = pd.DataFrame(rows)
    agg = (df.groupby("namespace")
             .agg(n_apps=("package", "nunique"), classes=("classes", "sum"),
                  apps=("package", lambda s: "; ".join(sorted(x.split(".")[-1] for x in s))))
             .sort_values(["n_apps", "classes"], ascending=False).reset_index())
    agg.to_csv("results/unmatched_namespaces.csv", index=False)
    print(f"{len(agg)} unmatched namespaces (of {len({k[1] for k in ns_classes})} third-party namespaces)"
          " -> results/unmatched_namespaces.csv")


if __name__ == "__main__":
    main(sys.argv)
