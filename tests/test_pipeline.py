import base64
import gzip
import hashlib
import json
import urllib.parse

import pytest
from mitmproxy import io
from mitmproxy.test import tflow, tutils

from pipeline.canaries import Canaries
from pipeline.detect import detect_row
from pipeline.parse import decode_body, parse_dir

GAID = "38400000-8cf0-11bd-b23e-10b96e40000d"
C = Canaries(gaid=GAID, lat=4.6097123, lon=-74.0817456, min_decimals=2,
             device={"android_id": "9774d56d682e549c", "model": "sdk_gphone64_arm64"})


# ---------------------------------------------------------------- string canaries
@pytest.mark.parametrize("variant", list(C.string_variants()["gaid"].keys()))
def test_every_gaid_variant_is_found(variant):
    needle = C.string_variants()["gaid"][variant]
    hits = C.find(f'{{"x":"abc","id":"{needle}","y":1}}')
    assert ("gaid", variant) in {(h.canary, h.variant) for h in hits}


def test_hashes_are_of_lowercase_and_uppercase_gaid():
    v = C.string_variants()["gaid"]
    assert v["sha256"] == hashlib.sha256(GAID.encode()).hexdigest()
    assert v["md5_upper"] == hashlib.md5(GAID.upper().encode()).hexdigest()


def test_uppercase_gaid_matches_case_insensitively():
    assert any(h.canary == "gaid" for h in C.find("adid=" + GAID.upper()))


def test_android_id_and_model():
    hits = {(h.canary, h.variant) for h in C.find("aid=9774d56d682e549c&m=sdk_gphone64_arm64")}
    assert ("android_id", "plain") in hits and ("model", "plain") in hits


def test_canary_inside_base64_blob():
    blob = base64.b64encode(json.dumps({"ifa": GAID, "os": "android"}).encode()).decode()
    assert ("gaid", "b64:plain") in {(h.canary, h.variant) for h in C.find(f"payload={blob}")}


def test_no_false_positive_on_unrelated_text():
    assert C.find("hello world 12.34 56.78 uuid=11111111-2222-3333-4444-555555555555") == []


# ---------------------------------------------------------------- location
@pytest.mark.parametrize("lat,lon,precision", [
    ("4.6097123", "-74.0817456", 7),
    ("4.60971", "-74.08175", 5),   # rounded
    ("4.60971", "-74.08174", 5),   # truncated
    ("4.610", "-74.082", 3),       # rounded
    ("4.61", "-74.08", 2),
])
def test_location_precisions(lat, lon, precision):
    hits = [h for h in C.find(f'{{"lat":{lat},"lng":{lon}}}') if h.canary == "location"]
    assert [h.variant for h in hits] == [f"decimals={precision}"]


def test_location_requires_both_coordinates():
    assert not [h for h in C.find("lat=4.6097123") if h.canary == "location"]


def test_location_not_matched_inside_longer_number():
    assert not [h for h in C.find("a=14.6097123 b=-174.0817456") if h.canary == "location"]


def test_below_min_decimals_ignored():
    assert not [h for h in C.find("lat=4.6 lon=-74.1") if h.canary == "location"]


# ---------------------------------------------------------------- body decoding
def test_decode_manual_gzip_json():
    status, text = decode_body(gzip.compress(b'{"a": 1}'), "application/octet-stream")
    assert status == "json" and json.loads(text) == {"a": 1}


def test_decode_opaque_random_bytes():
    assert decode_body(bytes(range(256)) * 4, "application/octet-stream")[0] in ("opaque", "protobuf_raw")


# ---------------------------------------------------------------- end to end
def _flow(host, path, body=b"", headers=(), method="POST"):
    f = tflow.tflow(resp=True)
    f.request = tutils.treq(host=host, port=443, scheme=b"https", authority=host.encode(),
                            method=method.encode(), path=path.encode(), content=body)
    for k, v in headers:
        f.request.headers[k] = v
    return f


def test_parse_and_detect_fields(tmp_path):
    flows = [
        _flow("ads.adnetwork.example.co.uk", f"/v1/ad?ifa={GAID}&ll=4.60971,-74.08175", method="GET"),
        _flow("events.analytics.example.com", "/track",
              gzip.compress(json.dumps({"device": {"adid_sha1": hashlib.sha1(GAID.encode()).hexdigest()},
                                        "geo": {"lat": 4.6097123, "lon": -74.0817456}}).encode()),
              headers=[("content-encoding", "gzip"), ("content-type", "application/json")]),
        _flow("cdn.example.net", "/img.png", method="GET"),
    ]
    cap = tmp_path / "com.example.app_baseline_20261201T120000.mitm"
    with cap.open("wb") as fh:
        w = io.FlowWriter(fh)
        for f in flows:
            w.add(f)

    df = parse_dir(tmp_path)
    assert list(df["app"].unique()) == ["com.example.app"]
    assert set(df["reg_domain"]) == {"example.co.uk", "example.com", "example.net"}
    assert df.loc[df.host.str.startswith("events"), "body_status"].item() == "json"

    hits = [h for row in df.to_dict("records") for h in detect_row(row, C)]
    got = {(h["host"].split(".")[0], h["canary"], h["variant"], h["field"]) for h in hits}
    assert ("ads", "gaid", "plain", "query:ifa") in got
    assert ("ads", "location", "decimals=5", "query:ll") in got
    assert ("events", "gaid", "sha1", "body:device.adid_sha1") in got
    assert ("events", "location", "decimals=7", "body:geo.lat|body:geo.lon") in got
    assert not [h for h in hits if h["host"].startswith("cdn")]


# ---------------------------------------------------------------- protobuf / gRPC / integer coords
import struct  # noqa: E402


def _grpc(payload: bytes, compressed: bool = False) -> bytes:
    if compressed:
        payload = gzip.compress(payload)
    return bytes([int(compressed)]) + len(payload).to_bytes(4, "big") + payload


def _proto_coords_double(lat, lon) -> bytes:
    inner = b"\x09" + struct.pack("<d", lat) + b"\x11" + struct.pack("<d", lon)
    return b"\x0a" + bytes([len(inner)]) + inner  # field 1 = nested message {1: lat, 2: lon}


@pytest.mark.parametrize("compressed", [False, True])
def test_grpc_double_coordinates_detected(compressed):
    status, text = decode_body(_grpc(_proto_coords_double(4.6097123, -74.0817456), compressed), "application/grpc")
    assert status == "protobuf_raw"
    row = {"path": "/svc", "query": "[]", "req_headers": "[]", "body_text": text, "body_status": status}
    hits = detect_row(row, C)
    assert [(h["canary"], h["variant"]) for h in hits] == [("location", "decimals=7")]


def test_float32_coordinates_detected():
    msg = b"\x0d" + struct.pack("<f", 4.6097123) + b"\x15" + struct.pack("<f", -74.0817456)
    status, text = decode_body(msg, "application/x-protobuf")
    hits = [h for h in C.find(text) if h.canary == "location"]
    assert hits and int(hits[0].variant.split("=")[1].split(",")[0]) >= 4


@pytest.mark.parametrize("lat,lon,variant", [
    ("46097123", "-740817456", "decimals=7,int"),
    ("4609712", "-74081746", "decimals=6,int"),
])
def test_integer_scaled_coordinates(lat, lon, variant):
    hits = [h for h in C.find(f"latE7={lat}&lngE7={lon}") if h.canary == "location"]
    assert [h.variant for h in hits] == [variant]


def test_grpc_garbage_is_opaque():
    assert decode_body(b"\x00\x00\x00\x00\x09abc", "application/grpc")[0] == "opaque"


def test_per_app_android_ids_named_by_owner(tmp_path):
    (tmp_path / "canaries.yaml").write_text(
        f'gaid: "{GAID}"\nlocation: {{lat: 4.658275, lon: -74.093615}}\n')
    (tmp_path / "android_ids.yaml").write_text(
        '"com.a": "aaaaaaaaaaaaaaaa"\n"com.b": "aaaaaaaaaaaaaaaa"\n"com.c": "cccccccccccccccc"\n')
    c = Canaries.load(tmp_path / "canaries.yaml")
    hits = {(h.canary, h.variant) for h in c.find("x=AAAAAAAAAAAAAAAA&y=" + hashlib.sha256(b"cccccccccccccccc").hexdigest())}
    assert hits == {("android_id:com.a+com.b", "plain"), ("android_id:com.c", "sha256")}


def test_noisy_full_precision_double_matches():
    # Real case from Google Maps: canary 4.658275,-74.093615 sent as noisy doubles.
    c = Canaries(gaid=GAID, lat=4.658275, lon=-74.093615)
    text = '{"2": "13858286328436228096|-74.09361507743597", "3": "4616930769729402144|4.658274923143182"}'
    assert [h.variant for h in c.find(text) if h.canary == "location"] == ["decimals=6"]


def test_nearby_but_different_point_does_not_match():
    # Also from the Maps capture: a map-viewport corner ~100 m away must not count.
    c = Canaries(gaid=GAID, lat=4.658275, lon=-74.093615)
    assert not [h for h in c.find("4.657335574467194 -74.09381221979856") if h.canary == "location"]


def test_google_xgeo_header_base64_protobuf_with_unsigned_lon():
    # Real x-geo header from Google Maps (canary 4.658275,-74.093615): field 5 = {1: lat E7, 2: lon E7 as uint32}.
    c = Canaries(gaid=GAID, lat=4.658275, lon=-74.093615)
    row = {"path": "/", "query": "[]", "body_text": "", "body_status": "empty",
           "req_headers": json.dumps([["x-geo", "w CAEQDBigscnb_bKYAyoKDd7LxgIVKjbW0z0AQJxFQESaAQIgAA"]])}
    hits = [(h["canary"], h["variant"], h["field"]) for h in detect_row(row, c)]
    assert ("location", "b64:decimals=6,int", "header:x-geo") in hits  # capped at planted precision


# ---------------------------------------------------------------- device-state canaries
DS = {"battery": 73, "brightness": 137, "volume": 7, "volume_max": 15,
      "acceleration": [0.4321, 6.8765, 7.0234]}
CD = Canaries(gaid=GAID, lat=4.6097123, lon=-74.0817456, device_state=DS)


def _row(query=(), body=None, headers=()):
    return {"path": "/", "query": json.dumps(list(query)), "req_headers": json.dumps(list(headers)),
            "body_text": json.dumps(body) if body is not None else "",
            "body_status": "json" if body is not None else "empty"}


@pytest.mark.parametrize("accel,precision", [
    ([0.4321, 6.8765, 7.0234], 4),
    ([0.43, 6.88, 7.02], 2),                          # rounded, as dumpsys shows them
    ([0.43209999799728394, 6.876500129699707, 7.023399829864502], 4),   # float32 widened
])
def test_acceleration_triple(accel, precision):
    hits = [(h["canary"], h["variant"]) for h in detect_row(_row(body={"sensors": {"acc": accel}}), CD)]
    assert ("acceleration", f"decimals={precision}") in hits


def test_acceleration_needs_all_axes():
    assert not [h for h in detect_row(_row(body={"x": 0.43, "y": 6.88}), CD) if h["canary"] == "acceleration"]


@pytest.mark.parametrize("field,value,canary,form", [
    ("battery_level", "73", "battery", "percent"),
    ("batt", "0.73", "battery", "fraction"),
    ("screen_brightness", "137", "brightness", "raw"),
    ("brt", "0.54", "brightness", "fraction"),
    ("volume", "47%", "volume", "percent"),
    ("vol", "7", "volume", "index"),
])
def test_device_scalars_in_query(field, value, canary, form):
    hits = {(h["canary"], h["variant"], h["field"]) for h in detect_row(_row(query=[[field, value]]), CD)}
    assert (canary, form, f"query:{field}") in hits


def test_device_scalar_in_nested_json():
    hits = {(h["canary"], h["field"]) for h in detect_row(_row(body={"device": {"batteryLevel": 73}}), CD)}
    assert ("battery", "body:device.batteryLevel") in hits


def test_device_scalars_need_key_and_precision():
    rows = [_row(query=[["page", "73"]]),          # right value, unrelated key
            _row(query=[["battery", "74"]]),       # right key, wrong value
            _row(query=[["batt", "0.7"]])]         # fraction with too little precision
    assert not [h for r in rows for h in detect_row(r, CD) if h["canary"] in ("battery", "volume", "brightness")]


def test_device_access_evidence_parsing(tmp_path):
    from pipeline.device_access import parse_evidence
    f = tmp_path / "com.example.app_baseline_20261201T120000.device.txt"
    f.write_text("""# session
## appops
    Package com.example.app:
      CAMERA (allow):
        null=[
          Access: [top-s] 2026-12-01 12:00:01.000 (-1m)
        ]
      FINE_LOCATION (allow):
        ads=[
          Access: [bg-s] 2026-12-01 12:00:02.000 (-1m)
          Access: [bg-s] 2026-12-01 12:00:03.000 (-1m)
        ]
## sensor_registrations
12:00:05 + 0x00000000 pid=123 uid=10150 package=com.unity3d.ads.core.data.repository.AccelerometerRepository samplingPeriod=20000us batchingPeriod=0us
## sensor_list
0x00000000) Goldfish 3-axis Accelerometer
## granted_permissions
android.permission.CAMERA: granted=true
""")
    rows = {(r["kind"], r["item"], r["detail"]) for r in parse_evidence(f)}
    assert ("appop", "CAMERA", "mode=allow; last_access_entries=1; last_reject_entries=0; states=top-s") in rows
    assert ("appop", "FINE_LOCATION", "mode=allow; last_access_entries=2; last_reject_entries=0; states=bg-s; tag=ads") in rows
    assert ("sensor", "Goldfish 3-axis Accelerometer",
            "listener=com.unity3d.ads.core.data.repository.AccelerometerRepository; every 20 ms") in rows
    assert ("permission", "CAMERA", "android.permission.CAMERA") in rows


def test_scalar_inside_json_string_inside_form():
    inner = json.dumps({"ANALOG": json.dumps({"battery": "73.0", "charging": "0"})})
    row = {"path": "/", "query": "[]", "req_headers": "[]", "body_status": "form",
           "body_text": urllib.parse.urlencode({"payload": inner})}
    hits = {(h["canary"], h["field"]) for h in detect_row(row, CD)}
    assert ("battery", "body:payload.ANALOG.battery") in hits


@pytest.mark.parametrize("path,variant", [
    ("/mobile/-74.0817456,4.6097123.json", "decimals=7"),   # number followed by ".json"
])
def test_location_in_path_before_extension(path, variant):
    hits = {(h["canary"], h["variant"]) for h in detect_row(_row() | {"path": path}, CD)}
    assert ("location", variant) in hits


def test_location_geohash():
    from pipeline.canaries import geohash_encode
    gh = geohash_encode(4.6097123, -74.0817456, 12)
    hits = {(h["canary"], h["variant"]) for h in detect_row(_row() | {"path": f"/mobile/g-{gh[:7]}zz.json"}, CD)}
    assert ("location", "geohash=7") in hits
    # a 5-char match (city-level, ~5 km) is not reported; nor are ordinary words
    assert not [h for h in detect_row(_row() | {"path": f"/x/{gh[:5]}000/settings"}, CD) if h["canary"] == "location"]


def test_geohash_encode_known_value():
    from pipeline.canaries import geohash_encode
    assert geohash_encode(57.64911, 10.40744, 11) == "u4pruydqqvj"   # wikipedia example


def test_keyed_coarse_location():
    row = _row(query=[["latitude", "4.61"], ["longitude", "-74.1"]])   # CD canary 4.6097123,-74.0817456
    hits = {(h["canary"], h["variant"]) for h in detect_row(row, CD)}
    assert ("location", "keyed:decimals=1") in hits
    # same values under unrelated keys, or a wrong value, are not reported
    assert not [h for h in detect_row(_row(query=[["a", "4.61"], ["b", "-74.1"]]), CD) if h["canary"] == "location"]
    assert not [h for h in detect_row(_row(query=[["lat", "4.7"], ["lon", "-74.1"]]), CD) if h["canary"] == "location"]


# --- findings table (T4.4) ---
import pandas as pd

from pipeline.findings import build, variant_label


def test_findings_drop_model_and_join_company():
    hits = pd.DataFrame([
        {"capture": "c", "app": "a.b.app", "condition": "baseline", "flow_id": "1", "host": "x.ads.com",
         "reg_domain": "ads.com", "company": "", "canary": "gaid", "variant": "sha1", "field": "q", "match": "m"},
        {"capture": "c", "app": "a.b.app", "condition": "baseline", "flow_id": "2", "host": "x.ads.com",
         "reg_domain": "ads.com", "company": "", "canary": "model", "variant": "plain", "field": "h", "match": "m"},
        {"capture": "c", "app": "a.b.app", "condition": "baseline", "flow_id": "3", "host": "new.example",
         "reg_domain": "example", "company": "", "canary": "gaid", "variant": "plain", "field": "q", "match": "m"},
    ])
    dmap = pd.DataFrame([{"domain": "ads.com", "company": "AdCo", "parent": "P", "hq_country": "US",
                          "category": "SSP", "party": "third", "attribution_basis": "", "confidence": "high"}])
    f = build(hits, dmap)
    assert set(f["data"]) == {"Advertising ID"}
    adco = f[f["company"] == "AdCo"].iloc[0]
    assert adco["forms"] == "SHA-1 hash" and adco["requests"] == 1
    assert "example" in set(f["company"])  # unmapped domains fall back to the domain name


@pytest.mark.parametrize("canary,variant,label", [
    ("gaid", "b64:plain", "plain, base64-encoded"),
    ("location", "keyed:decimals=1", "coarsened to 1 decimal(s)"),
    ("location", "b64:geohash=7", "geohash (7 chars), base64-encoded"),
    ("gaid", "md5", "MD5 hash"),
])
def test_variant_labels(canary, variant, label):
    assert variant_label(canary, variant) == label


# ---------------------------------------------------------------- binary bodies (Thrift / custom)
import struct

from pipeline.canaries import find_binary_location


@pytest.mark.parametrize("fmt,scale,variant", [
    (">i", 1e6, "bin:int32e6-be"), ("<i", 1e7, "bin:int32e7-le"),
    (">f", 1, "bin:float32-be"), ("<d", 1, "bin:float64-le"),
])
def test_binary_coordinates(fmt, scale, variant):
    lat, lon = 4.6097123, -74.0817456
    enc = (lambda v: struct.pack(fmt, round(v * scale))) if "i" in fmt else (lambda v: struct.pack(fmt, v))
    raw = b"\x0b\x00\x01\x00\x00\x00\x03abc" + enc(lat) + b"\x08\x00\x02" + enc(lon) + b"\x00"
    assert variant in {h.variant for h in find_binary_location(raw, lat, lon)}


def test_binary_coordinates_via_detect_row_and_random_bytes_clean():
    import os
    raw = os.urandom(4096) + struct.pack(">i", 4609712) + os.urandom(7) + struct.pack(">i", -74081746)
    row = {"path": "/", "query": "[]", "req_headers": "[]", "body_text": "", "body_status": "opaque", "body_raw": raw}
    assert ("location", "bin:int32e6-be", "body(binary)") in {(h["canary"], h["variant"], h["field"]) for h in detect_row(row, CD)}
    assert not find_binary_location(os.urandom(200_000), 4.6097123, -74.0817456)
    assert not find_binary_location(struct.pack(">i", 4609712), 4.6097123, -74.0817456)  # lat alone


def _proto_row(body):
    return {"path": "/", "query": "[]", "req_headers": "[]", "body_text": json.dumps(body), "body_status": "protobuf_raw"}


def test_protobuf_unkeyed_device_values_need_two_in_same_message():
    # Ad-SDK-style: battery 0.73 and brightness 0.54 (137/255) as fixed32 leaves of one message
    row = _proto_row({"27": {"2": {"9": "1060823368|0.73", "16": "1057635697|0.54", "4": 5154}}})
    hits = {(h["canary"], h["variant"]) for h in detect_row(row, CD)}
    assert ("battery", "proto:fraction") in hits and ("brightness", "proto:fraction") in hits
    lone = _proto_row({"1": {"9": "1060823368|0.73", "4": 12}, "2": {"16": 0.54}})   # different parents
    assert not [h for h in detect_row(lone, CD) if h["variant"].startswith("proto:")]


def test_domain_map_layers_and_hosting_not_named():
    from pipeline.domain_map import classify, load_layers
    cfg, ddg, exo, cat, _, _ = load_layers()
    c = lambda d: classify(d, "", cfg, ddg, exo, cat)
    man = next(iter(cfg.get("manual") or {}), None)          # whatever the config's manual layer holds
    if man:
        assert c(man)["source"] == "manual"
    assert c("rayjump.com")["source"] == "ddg" and c("rayjump.com")["category"] == "advertising"
    assert c("amazonaws.com")["category"] == "hosting"
    assert c("doubleclick.net")["category"] == "advertising" and c("googleapis.com")["category"] == "platform"
    assert c("no-such-domain-xyz.example")["source"] == "unmapped"


def test_evidence_redactor():
    import hashlib
    from pipeline.canaries import Canaries
    from pipeline.evidence import Redactor
    c = Canaries(gaid="11111111-2222-3333-4444-555555555555", lat=4.6582751, lon=-74.0936151, min_decimals=2)
    red = Redactor(c, {"203.0.113.77": "operator public IP", "990011": "postal code"})
    out = red(f"id={c.gaid}&h={hashlib.sha1(c.gaid.encode()).hexdigest()}&ip=203.0.113.77&o=198.51.100.9"
              f"&lat=4.658275&mail=a@b.com&zip=990011&u=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    assert "<GAID canary, plain>" in out and "<GAID canary, sha1>" in out
    assert "203.0.113.77" not in out and "198.51.100.9" not in out and "990011" not in out
    assert "<latitude canary, 6 dp>" in out and "a@b.com" not in out and "aaaaaaaa-bbbb" not in out
    assert red("4616900398665948149|990011") == "<raw bits>|<redacted: postal code>"
    assert red("secret123", key="body:session_token").startswith("<redacted credential")
    assert red.check("ok 203.0.113.77") and not red.check("| `19.2.26.2` | value |")
