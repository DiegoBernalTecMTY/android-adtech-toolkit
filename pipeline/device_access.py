"""What the OS recorded each app doing during its session (data/raw/*.device.txt from capture.sh).

    python -m pipeline.device_access [data/raw] [results/device_access.csv]

One row per (session, kind, item):
  kind=appop   item = AppOps operation (FINE_LOCATION, CAMERA, RECORD_AUDIO, READ_CLIPBOARD,
               READ_CONTACTS, ...). AppOps keeps only the LAST access/reject per app state (top, fg,
               bg, cch...), so the entry counts are not totals: they say in which states it happened. Also the
               attribution tag when the app used one.
  kind=sensor  item = sensor name, detail = the listener's code package (often the SDK) and
               sampling period.
  kind=permission  item = runtime/normal permission granted at the end of the session.
Sensors need no permission, so the sensor rows are the only record of motion-sensor use.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pandas as pd

from pipeline.parse import parse_capture_name

_OP = re.compile(r"^\s{6}([A-Z_]+) \(([^)]*)\):")          # "      CAMERA (allow):"
_TAG = re.compile(r"^\s{8}(\S+)=\[")                        # "        null=["
_EVENT = re.compile(r"^\s+(Access|Reject): \[([^\]]*)\]")  # "Access: [top-s] 2026-..."
_REG = re.compile(r"\+ (0x[0-9a-f]+) pid=\s*\d+ uid=\d+ package=(\S+)(?: samplingPeriod=(\d+)us)?")
_SENSOR = re.compile(r"^(0x[0-9a-f]+|0+)\)\s*(.+?)\s*$")   # handle 0 prints as "0000000000"


def parse_evidence(path: Path) -> list[dict]:
    app, cond, ts = parse_capture_name(Path(path.name.replace(".device.txt", ".mitm")))
    base = {"session": path.name.replace(".device.txt", ""), "app": app, "condition": cond}
    sections: dict[str, list[str]] = {}
    cur = None
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("## "):
            cur = line[3:].strip(); sections[cur] = []
        elif cur:
            sections[cur].append(line)

    rows = []
    # AppOps: per-package block, ops with Access/Reject events (state = top/fg/bg/cch...)
    op = mode = tag = None
    counts: dict[tuple, dict] = {}
    for line in sections.get("appops", []):
        if m := _OP.match(line):
            op, mode, tag = m.group(1), m.group(2), None
        elif op and (m := _TAG.match(line)):
            tag = m.group(1)
        elif op and (m := _EVENT.match(line)):
            c = counts.setdefault((op, mode, tag), {"Access": 0, "Reject": 0, "states": set()})
            c[m.group(1)] += 1
            c["states"].add(m.group(2))
    for (op, mode, tag), c in counts.items():
        rows.append({**base, "kind": "appop", "item": op,
                     "detail": f"mode={mode}; last_access_entries={c['Access']}; last_reject_entries={c['Reject']}; "
                               f"states={','.join(sorted(c['states']))}"
                               + (f"; tag={tag}" if tag and tag != "null" else "")})

    names = {("0x00000000" if set(m.group(1)) == {"0"} else m.group(1)): m.group(2) for l in sections.get("sensor_list", []) if (m := _SENSOR.match(l.strip()))}
    seen = set()
    for line in sections.get("sensor_registrations", []):
        if (m := _REG.search(line)) and (m.group(1), m.group(2)) not in seen:
            seen.add((m.group(1), m.group(2)))
            period = f"; every {int(m.group(3)) / 1000:g} ms" if m.group(3) else ""
            rows.append({**base, "kind": "sensor", "item": names.get(m.group(1), m.group(1)),
                         "detail": f"listener={m.group(2)}{period}"})

    for line in sections.get("granted_permissions", []):
        if p := line.split(":")[0].strip():
            rows.append({**base, "kind": "permission", "item": p.rsplit(".", 1)[-1], "detail": p})
    return rows


def main(argv: list[str]) -> None:
    src = Path(argv[1] if len(argv) > 1 else "data/raw")
    out = Path(argv[2] if len(argv) > 2 else "results/device_access.csv")
    rows = [r for f in sorted(src.glob("*.device.txt")) for r in parse_evidence(f)]
    df = pd.DataFrame(rows, columns=["session", "app", "condition", "kind", "item", "detail"])
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    print(f"{len(df)} rows from {df['session'].nunique()} sessions -> {out}")
    if len(df):
        print(df[df.kind != "permission"].to_string(index=False, max_colwidth=80))


if __name__ == "__main__":
    main(sys.argv)
