"""T4.1 - Turn every .mitm capture into one row per HTTP request.

    python -m pipeline.parse [data/raw] [data/processed/requests.parquet]

Capture filenames must follow <app>_<condition>_<timestamp>.mitm (see scripts/capture.sh).
The output contains unredacted headers and bodies and is gitignored.
"""
from __future__ import annotations

import gzip
import json
import sys
import struct
import time
import urllib.parse
import zlib
from pathlib import Path

import pandas as pd
import tldextract
from mitmproxy import http, io

# Offline: use the public suffix list snapshot bundled with tldextract.
_tld = tldextract.TLDExtract(suffix_list_urls=())


def registered_domain(host: str) -> str:
    ext = _tld(host)
    return ext.top_domain_under_public_suffix or host


def parse_capture_name(path: Path) -> tuple[str, str, str]:
    """com.example.app_baseline_20261201T120000.mitm -> (app, condition, timestamp)."""
    parts = path.stem.rsplit("_", 2)
    if len(parts) != 3:
        raise ValueError(f"Capture name does not match <app>_<condition>_<timestamp>: {path.name}")
    return parts[0], parts[1], parts[2]


RAW_KEEP = 1 << 20  # opaque bodies keep their first 1 MB of bytes for the binary scan in detect


def inflate(raw: bytes) -> bytes | None:
    """Some SDKs gzip/deflate bodies themselves without a Content-Encoding header.
    Returns the inflated bytes, the input unchanged, or None for a broken gzip stream."""
    if raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw)
        except OSError:
            return None
    if raw[:1] == b"\x78":
        try:
            return zlib.decompress(raw)
        except zlib.error:
            pass
    return raw


def decode_body(raw: bytes, content_type: str) -> tuple[str, str]:
    """Return (status, text). status: empty|json|form|plain|protobuf_raw|compressed|opaque."""
    if not raw:
        return "empty", ""
    raw = inflate(raw)
    if raw is None:
        return "compressed", ""

    ct = (content_type or "").lower()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    if text is not None:
        stripped = text.lstrip()
        if stripped[:1] in "{[":
            try:
                return "json", json.dumps(json.loads(text), ensure_ascii=False)
            except json.JSONDecodeError:
                pass
        if "x-www-form-urlencoded" in ct:
            return "form", text
        if _mostly_printable(text):
            return "plain", text

    if "grpc" in ct:
        frames = _grpc_frames(raw)
        decoded = [_decode_protobuf(f) for f in frames] if frames is not None else None
        if decoded and all(d is not None for d in decoded):
            return "protobuf_raw", json.dumps([json.loads(d) for d in decoded], ensure_ascii=False)
        return "opaque", ""
    if "protobuf" in ct or "proto" in ct or text is None:
        decoded = _decode_protobuf(raw)
        if decoded is not None:
            return "protobuf_raw", decoded
    return "opaque", ""


def _grpc_frames(raw: bytes) -> list[bytes] | None:
    """Split a gRPC body: each message = 1 byte compressed-flag + 4 byte big-endian length + payload."""
    frames, pos = [], 0
    while pos < len(raw):
        if pos + 5 > len(raw):
            return None
        flag, length = raw[pos], int.from_bytes(raw[pos + 1 : pos + 5], "big")
        payload = raw[pos + 5 : pos + 5 + length]
        if len(payload) != length:
            return None
        if flag == 1:
            try:
                payload = gzip.decompress(payload)
            except OSError:
                return None
        frames.append(payload)
        pos += 5 + length
    return frames


def _decode_protobuf(raw: bytes) -> str | None:
    if not raw:
        return "{}"
    try:
        import blackboxprotobuf

        msg, typedef = blackboxprotobuf.decode_message(raw)
    except Exception:
        return None
    return json.dumps(_annotate_fixed(msg, typedef), ensure_ascii=False, default=_bytes_to_str)


def _annotate_fixed(msg, typedef):
    """Without a schema, 8/4-byte fields decode as integers, but are often doubles/floats
    (e.g. coordinates). Render them as "<int>|<float>" so both readings are searchable."""
    if isinstance(msg, list):
        return [_annotate_fixed(m, typedef) for m in msg]
    if not isinstance(msg, dict):
        return msg
    out = {}
    for key, value in msg.items():
        td = typedef.get(key.split("-")[0], {}) if isinstance(typedef, dict) else {}
        kind = td.get("type")
        if kind == "message":
            out[key] = _annotate_fixed(value, td.get("message_typedef", {}))
        elif kind in ("fixed64", "fixed32"):
            vals = value if isinstance(value, list) else [value]
            ann = [_fixed_as_float(v, kind) for v in vals]
            out[key] = ann if isinstance(value, list) else ann[0]
        else:
            out[key] = value
    return out


def _fixed_as_float(v: int, kind: str):
    if kind == "fixed64":
        f = struct.unpack("<d", struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))[0]
        text = repr(f)
    else:
        packed = struct.pack("<I", v & 0xFFFFFFFF)
        f = struct.unpack("<f", packed)[0]
        # shortest decimal that round-trips to the same float32
        text = next((s for d in range(1, 10) if struct.pack("<f", float(s := f"{f:.{d}f}")) == packed), repr(f))
    plausible = f == f and 1e-6 < abs(f) < 1e9  # skip NaN / inf / denormal noise
    return f"{v}|{text}" if plausible else v


def _bytes_to_str(o):
    if isinstance(o, (bytes, bytearray)):
        return bytes(o).decode("utf-8", errors="replace")
    return str(o)


def _mostly_printable(text: str) -> bool:
    return bool(text) and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.95


def flow_to_row(flow: http.HTTPFlow, app: str, condition: str, session_ts: str, capture: str) -> dict:
    req = flow.request
    try:
        raw = req.get_content(strict=False) or b""  # undoes Content-Encoding (gzip/br/deflate/zstd)
        enc_failed = False
    except ValueError:
        raw, enc_failed = req.raw_content or b"", True
    status, text = ("compressed", "") if enc_failed else decode_body(raw, req.headers.get("content-type", ""))
    # Binary formats (Thrift, custom) cannot be turned into text: keep the bytes for detect's
    # binary scan (coordinates packed as int32 x 10^6, float, double).
    body_raw = (inflate(raw) or b"")[:RAW_KEEP] if status == "opaque" else None
    return {
        "capture": capture,
        "app": app,
        "condition": condition,
        "session_ts": session_ts,
        "flow_id": flow.id,
        "timestamp": req.timestamp_start,
        "method": req.method,
        "scheme": req.scheme,
        "host": req.pretty_host,
        "reg_domain": registered_domain(req.pretty_host),
        "path": req.path.split("?", 1)[0],
        "query": json.dumps(list(req.query.items(multi=True)), ensure_ascii=False),
        "req_headers": json.dumps(list(req.headers.items(multi=True)), ensure_ascii=False),
        "content_type": req.headers.get("content-type", ""),
        "body_bytes": len(raw),
        "body_status": status,
        "body_text": text,
        "body_raw": body_raw,
        "status_code": flow.response.status_code if flow.response else None,
    }


def parse_dir(raw_dir: Path) -> pd.DataFrame:
    rows = []
    for path in sorted(raw_dir.glob("*.mitm")):
        app, condition, ts = parse_capture_name(path)
        with path.open("rb") as f:
            for flow in io.FlowReader(f).stream():
                if isinstance(flow, http.HTTPFlow):
                    rows.append(flow_to_row(flow, app, condition, ts, path.name))
    return pd.DataFrame(rows)


def main(argv: list[str]) -> None:
    raw_dir = Path(argv[1] if len(argv) > 1 else "data/raw")
    out = Path(argv[2] if len(argv) > 2 else "data/processed/requests.parquet")
    t0 = time.time()
    df = parse_dir(raw_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    print(f"{len(df)} requests from {df['capture'].nunique() if len(df) else 0} captures -> {out} ({time.time() - t0:.1f}s)")
    if len(df):
        print(df["body_status"].value_counts().to_string())


if __name__ == "__main__":
    main(sys.argv)
