"""T4.3 - Search every request for canary values and record which field carried them.

    python -m pipeline.detect [config/canaries.yaml] [data/processed/requests.parquet] [results/canary_hits.csv]

Fields searched: path, each query parameter, each request header, and the body
(each JSON leaf / form key when the body is structured, otherwise the whole body).
Location needs lat AND lon in the same request, acceleration all three axes; their field column
lists where each value was found. Battery / brightness / volume are matched per field and only
when the field's key names them (e.g. 'battery_level=73', 'device.brt=0.54').
If results/domain_map.csv exists, the company column is filled from it.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.parse
from pathlib import Path

import pandas as pd

from decimal import Decimal

from pipeline.canaries import (DEVICE_KEY_HINTS, Canaries, _decimals, _round, _trunc,
                               device_scalar_targets, find_binary_location, match_scalar)

HIT_COLUMNS = ["capture", "app", "condition", "flow_id", "host", "reg_domain", "company",
               "canary", "variant", "field", "match"]


def request_fields(row: dict) -> list[tuple[str, str]]:
    """Split a request row into (field_name, text) pairs."""
    fields = [("path", urllib.parse.unquote(row.get("path") or ""))]
    for k, v in json.loads(row.get("query") or "[]"):
        fields.append((f"query:{k}", f"{k}={v}"))
    for k, v in json.loads(row.get("req_headers") or "[]"):
        fields.append((f"header:{k.lower()}", v))

    body, status = row.get("body_text") or "", row.get("body_status")
    if status in ("json", "protobuf_raw"):
        try:
            fields.extend((f"body:{p}", s) for p, s in _flatten(json.loads(body)))
        except json.JSONDecodeError:
            fields.append(("body", body))
    elif status == "form":
        for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True):
            fields.append((f"body:{k}", f"{k}={v}"))
            fields.extend((f"body:{p}", t) for p, t in _embedded_json(v, k))
    elif body:
        fields.append(("body", body))
    return fields


def _embedded_json(s: str, prefix: str):
    """JSON objects/arrays serialized into a string value (e.g. Facebook's form field
    payload={"ANALOG":"{\\"battery\\":\\"73.0\\"}"}) are flattened as well."""
    s = s.strip()
    if len(s) > 1 and s[0] in "{[" and s[-1] in "}]":
        try:
            obj = json.loads(s)
        except ValueError:
            return
        if isinstance(obj, (dict, list)):
            yield from _flatten(obj, prefix)


def _flatten(obj, prefix: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _flatten(v, f"{prefix}[{i}]")
    elif isinstance(obj, str) and (nested := list(_embedded_json(obj, prefix))):
        yield prefix or "$", f"{prefix.rsplit('.', 1)[-1]}={obj}"
        yield from nested
    elif obj is not None:
        # Keep the key in the text so "lat":4.6 style pairs survive flattening.
        yield prefix or "$", f"{prefix.rsplit('.', 1)[-1]}={obj}"


def detect_row(row: dict, canaries: Canaries) -> list[dict]:
    base = {k: row.get(k) for k in ("capture", "app", "condition", "flow_id", "host", "reg_domain")}
    hits = []
    fields = request_fields(row)
    for name, text in fields:
        for h in canaries.find(text):
            if h.canary not in ("location", "acceleration"):  # multi-value: whole request below
                hits.append({**base, "canary": h.canary, "variant": h.variant, "field": name, "match": h.match})

    combined = "\n".join(t for _, t in fields)
    for h in canaries.find(combined):
        if h.canary == "location":
            # match is "lat,lon" for plain hits, or the base64 blob for b64:* hits
            tokens = h.match.split(",")
            where = sorted({n for n, t in fields if any(tok in t for tok in tokens)})
            hits.append({**base, "canary": "location", "variant": h.variant,
                         "field": "|".join(where), "match": h.match})
        elif h.canary == "acceleration":
            tokens = h.match.split(",")
            where = sorted({n for n, t in fields if any(tok in t for tok in tokens)})
            hits.append({**base, "canary": "acceleration", "variant": h.variant,
                         "field": "|".join(where), "match": h.match})

    if not any(h["canary"] == "location" for h in hits):
        hits.extend({**base, **h} for h in keyed_coarse_location(fields, canaries))
    raw = row.get("body_raw")
    if raw is not None and len(raw) and canaries.lat is not None and not any(h["canary"] == "location" for h in hits):
        hits.extend({**base, "canary": h.canary, "variant": h.variant, "field": "body(binary)", "match": h.match}
                    for h in find_binary_location(bytes(raw), canaries.lat, canaries.lon))
    keyed = device_scalar_hits(fields, canaries.device_state)
    hits.extend({**base, **h} for h in keyed)
    if row.get("body_status") == "protobuf_raw":
        done = {(h["field"], h["canary"]) for h in keyed}
        hits.extend({**base, **h} for h in proto_unkeyed_device_hits(fields, canaries.device_state)
                    if (h["field"], h["canary"]) not in done)
    return hits


_LAT_KEY = re.compile(r"(^|[^a-z])lat(itude)?$", re.I)
_LON_KEY = re.compile(r"(^|[^a-z])(lon|lng|long|longitude)$", re.I)


def keyed_coarse_location(fields: list[tuple[str, str]], canaries: Canaries) -> list[dict]:
    """Coarsened location (e.g. latitude=4.66&longitude=-74.1) that the general matcher
    skips because a 1-decimal number alone is too ambiguous: accepted only when the field keys
    name latitude AND longitude. Variant 'keyed:decimals=N' (N = the coarser of the two)."""
    if canaries.lat is None or canaries.lon is None:
        return []
    found = {}
    for name, text in fields:
        leaf = name.split(":", 1)[-1].rsplit(".", 1)[-1]
        value = text.rsplit("=", 1)[-1].strip().strip('"')
        if not re.fullmatch(r"-?\d{1,3}\.\d+", value):
            continue
        for axis, rx, target in (("lat", _LAT_KEY, canaries.lat), ("lon", _LON_KEY, canaries.lon)):
            if rx.search(leaf):
                d = len(value.split(".")[1])
                if d > _decimals(target):
                    continue  # more precise forms are the general matcher's job
                if Decimal(value) in (_trunc(target, d), _round(target, d)) and d > found.get(axis, (0,))[0]:
                    found[axis] = (d, name, value)
    if "lat" in found and "lon" in found:
        prec = min(found["lat"][0], found["lon"][0])
        return [{"canary": "location", "variant": f"keyed:decimals={prec}",
                 "field": f"{found['lat'][1]}|{found['lon'][1]}",
                 "match": f"{found['lat'][2]},{found['lon'][2]}"}]
    return []


_SCALAR_RE = re.compile(r"^\s*\"?(-?\d+(?:\.\d+)?)\s*%?\"?\s*$")


def device_scalar_hits(fields: list[tuple[str, str]], device_state: dict) -> list[dict]:
    """Battery / brightness / volume canaries: the field's key must contain a hint
    (e.g. 'batt') AND its value must equal the planted value in some form."""
    targets = device_scalar_targets(device_state)
    out = []
    for name, text in fields:
        key = name.lower()
        value = text.rsplit("=", 1)[-1] if name.startswith(("query:", "body:")) else text
        m = _SCALAR_RE.match(value)
        if not m:
            continue
        for canary, forms in targets.items():
            if not any(h in key for h in DEVICE_KEY_HINTS[canary]):
                continue
            for form, v in forms:
                if match_scalar(m.group(1), v):
                    out.append({"canary": canary, "variant": form, "field": name, "match": m.group(1)})
                    break
    return out


def proto_unkeyed_device_hits(fields: list[tuple[str, str]], device_state: dict) -> list[dict]:
    """Schema-less protobuf has numeric keys (e.g. '27.2.9' = battery 0.73,
    '27.2.16' = brightness 0.54), so the key-hint rule cannot apply. A lone 0.54 is too common to
    count; accept these only when >= 2 DIFFERENT device canaries match leaves of the same parent
    message, in a decimal form (>= 2 decimals, i.e. fractions/percents with decimals, not bare ints).
    Variant 'proto:<form>'. fixed32/64 leaves are rendered '<int>|<float>': the float is used."""
    targets = device_scalar_targets(device_state)
    by_parent: dict[str, list[dict]] = {}
    for name, text in fields:
        if not name.startswith("body:"):
            continue
        path = name[5:]
        leaf = path.rsplit(".", 1)[-1]
        if not re.fullmatch(r"\d+(\[\d+\])?", leaf):
            continue
        value = text.rsplit("=", 1)[-1].rsplit("|", 1)[-1].strip()
        if not re.fullmatch(r"-?\d+\.\d{2,}", value):
            continue
        for canary, forms in targets.items():
            for form, v in forms:
                if match_scalar(value, v):
                    parent = path.rsplit(".", 1)[0] if "." in path else ""
                    by_parent.setdefault(parent, []).append(
                        {"canary": canary, "variant": f"proto:{form}", "field": name, "match": value})
                    break
    out = []
    for hits in by_parent.values():
        if len({h["canary"] for h in hits}) >= 2:
            out.extend(hits)
    return out


def main(argv: list[str]) -> None:
    cfg = argv[1] if len(argv) > 1 else "config/canaries.yaml"
    src = Path(argv[2] if len(argv) > 2 else "data/processed/requests.parquet")
    out = Path(argv[3] if len(argv) > 3 else "results/canary_hits.csv")
    canaries = Canaries.load(cfg)
    df = pd.read_parquet(src)
    hits = [h for row in df.to_dict("records") for h in detect_row(row, canaries)]
    hits_df = pd.DataFrame(hits, columns=[c for c in HIT_COLUMNS if c != "company"])

    dmap = Path("results/domain_map.csv")
    if dmap.exists():
        m = pd.read_csv(dmap)[["domain", "company"]].rename(columns={"domain": "reg_domain"})
        hits_df = hits_df.merge(m, on="reg_domain", how="left")
    else:
        hits_df["company"] = ""
    hits_df = hits_df[HIT_COLUMNS]

    out.parent.mkdir(parents=True, exist_ok=True)
    hits_df.to_csv(out, index=False)
    print(f"{len(hits_df)} hits in {hits_df['flow_id'].nunique() if len(hits_df) else 0} requests -> {out}")
    if len(hits_df):
        print(hits_df.groupby(["app", "canary"])["reg_domain"].nunique().rename("domains").to_string())


if __name__ == "__main__":
    main(sys.argv)
