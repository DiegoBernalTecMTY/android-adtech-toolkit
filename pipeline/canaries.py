"""Canary values: load them, precompute encoded/hashed variants, and detect them in text.

Detection strategy
------------------
* String canaries (GAID, Android ID, device strings) are expanded into a fixed set of
  variants (plain, upper/lower, no dashes, URL-encoded, base64, MD5/SHA-1/SHA-256) and
  searched case-insensitively as substrings.
* Coordinates are not matched as fixed strings. Every decimal number in the text is
  parsed and compared with the canary latitude/longitude: a token with d decimals matches
  if it equals the canary truncated OR rounded to d decimals. A location hit requires
  BOTH lat and lon in the same text, which keeps 2-decimal matches from being noise.
* Base64 blobs are decoded opportunistically and searched again, so a canary wrapped in
  base64 (e.g. a base64 JSON payload) is still found, tagged with the "b64:" prefix.

Run as a script to print the variants for your config:
    python -m pipeline.canaries config/canaries.yaml
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import sys
import urllib.parse
from dataclasses import dataclass, field
from decimal import ROUND_DOWN, ROUND_HALF_UP, Decimal
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Hit:
    canary: str      # gaid | location | android_id | model | build_fingerprint
    variant: str     # plain | upper | nodash | urlenc | base64 | md5 | sha1 | sha256 | decimals=N | b64:<variant>
    match: str       # the matched text (for evidence)


@dataclass
class Canaries:
    gaid: str
    lat: float
    lon: float
    min_decimals: int = 2
    device: dict[str, str] = field(default_factory=dict)
    # Per-app Android IDs (SSAID) {package: id}; apps never see device["android_id"] (the
    # shell's own value) since Android 8. Filled by scripts/pull_android_ids.sh.
    app_android_ids: dict[str, str] = field(default_factory=dict)
    # Device-state canaries planted by capture.sh (battery, brightness, volume, acceleration).
    device_state: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "Canaries":
        path = Path(path)
        cfg = yaml.safe_load(path.read_text())
        loc = cfg["location"]
        ids_file = path.with_name("android_ids.yaml")
        app_ids = yaml.safe_load(ids_file.read_text()) or {} if ids_file.exists() else {}
        return cls(
            gaid=str(cfg["gaid"]).strip(),
            lat=float(loc["lat"]),
            lon=float(loc["lon"]),
            min_decimals=int(loc.get("min_decimals", 2)),
            device={k: str(v) for k, v in (cfg.get("device") or {}).items() if v},
            app_android_ids={str(k): str(v) for k, v in app_ids.items()},
            device_state=cfg.get("device_state") or {},
        )

    # ------------------------------------------------------------------ variants
    def string_variants(self) -> dict[str, dict[str, str]]:
        """{canary_name: {variant_name: needle}} for all string canaries (cached)."""
        if getattr(self, "_variants", None) is None:
            self._variants = self._build_string_variants()
        return self._variants

    def _build_string_variants(self) -> dict[str, dict[str, str]]:
        out = {"gaid": _id_variants(self.gaid)}
        # Apps signed with the same key share an ID: one canary per distinct value,
        # named after every package that owns it ("android_id:pkg.a+pkg.b").
        by_value: dict[str, list[str]] = {}
        for pkg, value in sorted(self.app_android_ids.items()):
            by_value.setdefault(value.lower(), []).append(pkg)
        for value, pkgs in by_value.items():
            out[f"android_id:{'+'.join(pkgs)}"] = _id_variants(value)
        for name, value in self.device.items():
            if name == "android_id":
                out[name] = _id_variants(value)
            else:
                forms = {"plain": value,
                         "urlenc": urllib.parse.quote(value, safe=""),
                         "base64": base64.b64encode(value.encode()).decode()}
                out[name] = {k: v for i, (k, v) in enumerate(forms.items())
                             if v not in list(forms.values())[:i]}  # drop duplicates
        return out

    def coordinate_variants(self) -> dict[str, list[str]]:
        """Truncated and rounded forms, for documentation / manual grepping."""
        out = {}
        for name, v in (("lat", self.lat), ("lon", self.lon)):
            forms = set()
            for d in range(self.min_decimals, _decimals(v) + 1):
                forms.add(_fmt(_trunc(v, d), d))
                forms.add(_fmt(_round(v, d), d))
            out[name] = sorted(forms, key=len)
        return out

    # ------------------------------------------------------------------ detection
    def find(self, text: str, _depth: int = 0) -> list[Hit]:
        if not text:
            return []
        hits: list[Hit] = []
        low = text.lower()
        for canary, variants in self.string_variants().items():
            for variant, needle in variants.items():
                idx = low.find(needle.lower())
                if idx >= 0:
                    hits.append(Hit(canary, variant, text[idx : idx + len(needle)]))
        hits.extend(self._find_location(text))
        hits.extend(self._find_geohash(text))
        hits.extend(self._find_acceleration(text))

        if _depth == 0:
            for blob in _B64_RE.findall(text):
                decoded = _try_b64(blob)
                if decoded is None:
                    decoded = _try_b64_protobuf(blob)  # e.g. Google's x-geo header
                if decoded:
                    for h in self.find(decoded, _depth=1):
                        hits.append(Hit(h.canary, f"b64:{h.variant}", blob[:80]))
        return _dedupe(hits)

    def _find_geohash(self, text: str) -> list[Hit]:
        """Location as a geohash (base-32 cell id, e.g. 'g-d2g69bn76'). A token counts if
        it shares >= 6 leading characters with the canary's geohash (6 chars ~ 1.2 x 0.6 km cell;
        7 ~ 150 m; 8 ~ 40 m). The variant records the shared prefix length, i.e. the precision."""
        if self.lat is None or self.lon is None:
            return []
        target = geohash_encode(self.lat, self.lon, 12)
        best = None
        for m in _GEOHASH_RE.finditer(text):
            tok = m.group(0)
            k = next((i for i, (a, b) in enumerate(zip(tok, target)) if a != b), min(len(tok), 12))
            if k >= 6 and (best is None or k > best[0]):
                best = (k, tok)
        return [Hit("location", f"geohash={best[0]}", best[1])] if best else []

    def _find_location(self, text: str) -> list[Hit]:
        # Candidates: (decimal precision, token, value). Decimal tokens like 4.65827, plus
        # integer tokens read as degrees x 10^k (k=5..7, the "E7" style common in protobuf).
        candidates = []
        for m in _NUM_RE.finditer(text):
            tok = m.group(0)
            candidates.append((len(tok.split(".")[1]), tok, Decimal(tok), False))
        for m in _INT_RE.finditer(text):
            tok = m.group(0)
            n = int(tok)
            # Schema-less protobuf shows negative 32-bit ints as unsigned
            # (observed: lon -740936150 sent as 3554031146), so also try the signed reading.
            readings = [n] + ([n - 2**32] if 2**31 <= n < 2**32 else [])
            for v in readings:
                for k in (5, 6, 7):
                    candidates.append((k, tok, Decimal(v).scaleb(-k), True))

        best = _best_matches(candidates, {"lat": self.lat, "lon": self.lon}, self.min_decimals)
        if "lat" in best and "lon" in best:
            precision = min(best["lat"][0], best["lon"][0])
            variant = f"decimals={precision}" + (",int" if best["lat"][2] or best["lon"][2] else "")
            return [Hit("location", variant, f"{best['lat'][1]},{best['lon'][1]}")]
        return []

    def _find_acceleration(self, text: str) -> list[Hit]:
        """Planted accelerometer x:y:z; all three axes must appear (>= 2 decimals each)."""
        acc = self.device_state.get("acceleration")
        if not acc:
            return []
        candidates = [(len(m.group(0).split(".")[1]), m.group(0), Decimal(m.group(0)), False)
                      for m in _NUM_RE.finditer(text)]
        targets = {f"a{i}": float(v) for i, v in enumerate(acc)}
        best = _best_matches(candidates, targets, 2)
        if len(best) == len(targets):
            precision = min(b[0] for b in best.values())
            return [Hit("acceleration", f"decimals={precision}", ",".join(best[k][1] for k in targets))]
        return []


# ------------------------------------------------------------ binary bodies
# (label, numpy dtype, scale): ints are degrees x 10^k; floats are degrees.
_BIN_FORMS = [(f"int32e{k}-{e}", f"{o}i4", 10 ** k) for k in (5, 6, 7) for e, o in (("be", ">"), ("le", "<"))] + \
             [(f"float32-{e}", f"{o}f4", 1) for e, o in (("be", ">"), ("le", "<"))] + \
             [(f"float64-{e}", f"{o}f8", 1) for e, o in (("be", ">"), ("le", "<"))]
# Degrees of tolerance: the device reports the planted fix rounded (4.6582751 -> 4.658275), and
# float32 holds ~7 significant digits (-74.09361 +- 4e-6).
_BIN_TOL = {"i4": 2e-6, "f4": 1e-5, "f8": 2e-6}


def find_binary_location(raw: bytes, lat: float, lon: float) -> list[Hit]:
    """Coordinates packed as binary numbers (Thrift/custom formats: e.g. int32 x 10^6
    big-endian). Every byte offset is read in each form; a hit needs lat AND lon in the same form.
    For E5 the tolerance is the format's own resolution (1e-5). A chance match of both values is
    negligible (two specific 32-bit patterns in one body)."""
    import numpy as np

    hits = []
    if not raw or len(raw) < 8:
        return hits
    for label, dtype, scale in _BIN_FORMS:
        size = int(dtype[-1])
        tol = max(_BIN_TOL[dtype[1:]], 1 / scale if scale > 1 else 0)
        found = {}
        for off in range(size):
            n = (len(raw) - off) // size
            if n <= 0:
                continue
            with np.errstate(all="ignore"):
                vals = np.frombuffer(raw, dtype=dtype, count=n, offset=off).astype("f8") / scale
            for name, target in (("lat", lat), ("lon", lon)):
                if name not in found and np.any(np.abs(vals - target) <= tol):
                    found[name] = float(vals[np.argmin(np.abs(vals - target))])
        if len(found) == 2:
            hits.append(Hit("location", f"bin:{label}", f"{found['lat']:.7g},{found['lon']:.7g}"))
    return hits


# ---------------------------------------------------------------------- helpers
def _best_matches(candidates, targets: dict[str, float], min_decimals: int) -> dict:
    """{target_name: (effective_precision, token, is_int)} for the most precise match of each.

    A token with d decimals matches a target if it equals the target truncated or rounded to
    d decimals. Tokens with MORE decimals than the target (sensor/float noise, observed:
    4.658274923143182 for canary 4.658275) match within half a unit of the target's last
    digit, and precision is capped at what was planted."""
    best = {}
    for d, tok, val, is_int in candidates:
        if d < min_decimals:
            continue
        for name, target in targets.items():
            full = _decimals(target)
            if d > full:
                ok = abs(val - Decimal(repr(target))) <= Decimal(1).scaleb(-full) / 2
                eff = full
            else:
                ok = val in (_trunc(target, d), _round(target, d))
                eff = d
            if ok and eff > best.get(name, (0,))[0]:
                best[name] = (eff, tok, is_int)
    return best


# Scalar device-state canaries are only meaningful next to a matching key (a bare "73" is
# everywhere), so they are matched per field in pipeline/detect.py using these key hints.
DEVICE_KEY_HINTS = {
    "battery": ("batt",),
    "brightness": ("bright", "brt"),
    "volume": ("vol",),
}


def device_scalar_targets(ds: dict) -> dict[str, list[tuple[str, float]]]:
    """{canary: [(form, value)]} - each planted value as raw, fraction and percent forms."""
    out = {}
    if "battery" in ds:
        b = float(ds["battery"])
        out["battery"] = [("percent", b), ("fraction", b / 100)]
    if "brightness" in ds:
        r = float(ds["brightness"])
        out["brightness"] = [("raw", r), ("fraction", r / 255), ("percent", r / 255 * 100)]
    if "volume" in ds:
        v, mx = float(ds["volume"]), float(ds.get("volume_max", 15))
        out["volume"] = [("index", v), ("fraction", v / mx), ("percent", v / mx * 100)]
    return out


def match_scalar(token: str, value: float) -> bool:
    """token (as sent) equals value at the token's own precision; fractions need >= 2 decimals."""
    d = len(token.split(".")[1]) if "." in token else 0
    if value < 1 and d < 2:
        return False
    return abs(Decimal(token) - Decimal(repr(value))) <= Decimal(1).scaleb(-d) / 2


_NUM_RE = re.compile(r"(?<![\w.])-?\d{1,3}\.\d+(?!\d|\.\d)")   # "4.658275.json" ok, "1.2.3" not
_INT_RE = re.compile(r"(?<![\w.])-?\d{6,10}(?![\w]|\.\d)")
_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")


def _id_variants(value: str) -> dict[str, str]:
    v = value.strip()
    lower, upper = v.lower(), v.upper()
    variants = {
        "plain": lower,
        "nodash": lower.replace("-", ""),
        "urlenc": urllib.parse.quote(lower, safe=""),
        "base64": base64.b64encode(lower.encode()).decode(),
        "base64_upper": base64.b64encode(upper.encode()).decode(),
    }
    for algo in ("md5", "sha1", "sha256"):
        variants[algo] = hashlib.new(algo, lower.encode()).hexdigest()
        variants[f"{algo}_upper"] = hashlib.new(algo, upper.encode()).hexdigest()
    # urlenc is identical to plain for UUIDs; drop exact duplicates, keep the first name.
    seen, unique = set(), {}
    for k, s in variants.items():
        if s.lower() not in seen:
            seen.add(s.lower())
            unique[k] = s
    return unique


_GH = "0123456789bcdefghjkmnpqrstuvwxyz"
_GEOHASH_RE = re.compile(r"(?<![0-9a-z])[0-9b-hjkmnp-z]{6,12}(?![0-9a-z])")


def geohash_encode(lat: float, lon: float, n: int) -> str:
    la, lo, even, out, bits, b = [-90.0, 90.0], [-180.0, 180.0], True, "", 0, 0
    while len(out) < n:
        r, v = (lo, lon) if even else (la, lat)
        mid = (r[0] + r[1]) / 2
        b = (b << 1) | (v >= mid)
        r[0 if v >= mid else 1] = mid
        even, bits = not even, bits + 1
        if bits == 5:
            out, bits, b = out + _GH[b], 0, 0
    return out


def _decimals(v: float) -> int:
    s = repr(v)
    return len(s.split(".")[1]) if "." in s else 0


def _trunc(v: float, d: int) -> Decimal:
    return Decimal(repr(v)).quantize(Decimal(1).scaleb(-d), rounding=ROUND_DOWN)


def _round(v: float, d: int) -> Decimal:
    return Decimal(repr(v)).quantize(Decimal(1).scaleb(-d), rounding=ROUND_HALF_UP)


def _fmt(v: Decimal, d: int) -> str:
    return f"{v:.{d}f}"


def _try_b64(blob: str) -> str | None:
    s = blob.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(c.isprintable() or c.isspace() for c in text)
    return text if text and printable / len(text) > 0.9 else None


def _try_b64_protobuf(blob: str) -> str | None:
    """Base64 that decodes to binary: try it as a protobuf message, rendered as JSON text."""
    s = blob.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    from pipeline.parse import _decode_protobuf  # local import: parse pulls in mitmproxy
    return _decode_protobuf(raw)


def _dedupe(hits: list[Hit]) -> list[Hit]:
    seen, out = set(), []
    for h in hits:
        key = (h.canary, h.variant)
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


if __name__ == "__main__":
    c = Canaries.load(sys.argv[1] if len(sys.argv) > 1 else "config/canaries.yaml")
    for canary, variants in c.string_variants().items():
        print(f"[{canary}]")
        for k, v in variants.items():
            print(f"  {k:14} {v}")
    for k, forms in c.coordinate_variants().items():
        print(f"[{k}] " + "  ".join(forms))
