"""T5.3 - Redacted evidence excerpts, one Markdown file per claim.

    python -m pipeline.evidence   -> results/evidence/<id>.md + results/evidence/README.md

Claims are listed in config/evidence.yaml. Each names one captured request (flow_id) and the fields
that prove it; the fields the detector matched are always included. A Frida claim names an event in a
<capture>.frida.jsonl log instead.

Redaction, applied to every value printed:
  1. canary values -> labelled placeholders (<GAID canary, sha1>, <latitude canary, 5 dp> ...): the
     match is shown without publishing the emulator's identifiers;
  2. operator-identifying literals from config/redact_private.yaml (gitignored): public IP, postal code
     and coordinates derived from it, the e-mail domain;
  3. every other IPv4/IPv6 address, e-mail address and UUID;
  4. values of credential-like keys (token, key, auth, cookie, session, user/account id, signature);
  5. long opaque strings (>= 32 chars) -> <opaque, N chars>.
After writing, every output is scanned for canary forms, private literals, IPs and e-mails; any
survivor aborts the run with an error.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pandas as pd
import yaml

from pipeline.canaries import Canaries, _try_b64, _try_b64_protobuf, geohash_encode
from pipeline.detect import request_fields

OUT = Path("results/evidence")
MAXLEN = 400
CRED_KEY = re.compile(r"(token|secret|passw|auth|cookie|session|signature|sig$|api_?key|appkey|app_key|"
                      r"user_?id|account|install_id|app[_-]?id|\bkey\b|x-amz)", re.I)
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
IPV6 = re.compile(r"(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}(?![0-9a-f:])", re.I)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
EMAIL_URLENC = re.compile(r"[\w.+-]+%40[\w-]+\.[\w.-]+")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
OPAQUE = re.compile(r"[A-Za-z0-9_\-+/=%]{32,}")


class Redactor:
    def __init__(self, c: Canaries, private: dict[str, str]):
        self.subs: list[tuple[re.Pattern, str]] = []
        for name, forms in c.string_variants().items():
            if name in ("model", "build_fingerprint"):
                continue  # public emulator strings, shown as is
            label = "GAID" if name == "gaid" else "Android ID" if name.startswith("android_id") else name
            for form, needle in sorted(forms.items(), key=lambda kv: -len(kv[1])):
                self.subs.append((re.compile(re.escape(needle), re.I), f"<{label} canary, {form}>"))
        for name, v in (("latitude", c.lat), ("longitude", c.lon)):
            head = f"{v:.3f}"[:-1]  # e.g. 4.65 / -74.09: any longer form is the canary
            self.subs.append((re.compile(re.escape(head) + r"\d+"),
                              lambda m, n=name: f"<{n} canary, {len(m.group(0).split('.')[1])} dp>"))
            for k in (5, 6, 7):
                self.subs.append((re.compile(rf"(?<!\d){int(v * 10 ** k)}(?!\d)"), f"<{name} canary, int x10^{k}>"))
        for n in range(6, 10):
            self.subs.append((re.compile(re.escape(geohash_encode(c.lat, c.lon, n))), f"<location canary, geohash {n}>"))
        for lit, label in sorted(private.items(), key=lambda kv: -len(kv[0])):
            self.subs.append((re.compile(re.escape(str(lit)), re.I), f"<redacted: {label}>"))
        self.forbidden = [str(x).lower() for x in private] + \
            [v.lower() for n, f in c.string_variants().items() if n not in ("model", "build_fingerprint") for v in f.values()]

    def full(self, text: str) -> str:
        """Redact without truncation (for windowing long decoded blobs)."""
        global MAXLEN
        keep, MAXLEN = MAXLEN, 10 ** 9
        try:
            return self(text)
        finally:
            MAXLEN = keep

    def __call__(self, text: str, key: str = "") -> str:
        if text is None:
            return ""
        s = str(text)
        if key and CRED_KEY.search(key.split(":")[-1]) and "canary" not in s:
            return f"<redacted credential/ID, {len(s)} chars>"
        for rx, rep in self.subs:
            s = rx.sub(rep, s)
        s = EMAIL.sub("<e-mail address>", s)
        s = EMAIL_URLENC.sub("<e-mail address, url-encoded>", s)
        s = IPV4.sub("<ip>", s)
        s = IPV6.sub("<ip6>", s)
        s = UUID.sub("<uuid>", s)
        s = OPAQUE.sub(lambda m: f"<opaque, {len(m.group(0))} chars>", s)
        # protobuf renders "raw_bits|decoded": the raw integer encodes the same number, so it goes too
        s = re.sub(r"(?<![\w])-?\d{5,}\|(?=<)", "<raw bits>|", s)
        return s if len(s) <= MAXLEN else s[:MAXLEN] + f" ... (+{len(s) - MAXLEN} chars)"

    def check(self, text: str) -> list[str]:
        low = text.lower()
        bad = [f"forbidden value #{i}" for i, f in enumerate(self.forbidden) if f and f in low]
        # field-name column (protobuf paths such as 19.2.26.2 look like IPs) is skipped for the IP check
        vals = "\n".join(re.sub(r"^\| `[^`]*` \|", "|", ln) for ln in text.splitlines())
        bad += [f"ip {m}" for m in IPV4.findall(vals)] + [f"email {m}" for m in EMAIL.findall(text)]
        return bad


def flatten(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def request_claim(cl, req, hits, red: Redactor) -> list[str]:
    row = req.loc[cl["flow_id"]].to_dict()
    fields = dict(request_fields(row))
    h = hits[(hits.flow_id == cl["flow_id"]) & (hits.canary != "model")]
    matched = {}
    for r in h.itertuples():
        for f in r.field.split("|"):
            matched.setdefault(f, set()).add(f"{r.canary} ({r.variant})")
    want = list(dict.fromkeys(cl.get("fields", []) + ([] if cl.get("only_listed") else sorted(matched))))
    lines = [f"- **App:** `{row['app']}` · session `{row['capture'].removesuffix('.mitm')}` "
             f"(condition `{row['condition']}`)",
             f"- **Request:** `{row['method']} {row['scheme']}://{row['host']}{red(row['path'])}`",
             f"- **Body format:** {row['body_status']}", ""]
    rows = []
    for f in want:
        if f in fields:
            rows.append((f, red(fields[f], f), "; ".join(sorted(matched.get(f, [])))))
        elif any(k.startswith(f) for k in fields):  # prefix selects a sub-tree
            for k in [k for k in fields if k.startswith(f)][:25]:
                rows.append((k, red(fields[k], k), "; ".join(sorted(matched.get(k, [])))))
    for f in cl.get("decode_b64_text", []):
        blob = fields[f].split("=", 1)[-1]
        text = _try_b64(blob) or _try_b64_protobuf(blob) or ""
        full = red.full(text)
        i = full.find("canary")
        # start at the URL holding the match when there is one (keeps unrelated IDs out of the window)
        st = full.rfind("http", max(0, i - 300), i) if i >= 0 else -1
        snip = full[st if st >= 0 else max(0, i - 60):i + 160] if i >= 0 else full[:MAXLEN]
        rows.append((f"{f} (base64-decoded, excerpt around the match)", "..." + snip + "...",
                     "; ".join(sorted(matched.get(f, [])))))
    dec = cl.get("decode_b64_protobuf")
    if dec:
        blob = fields[dec["field"]].split("=", 1)[-1]
        obj = json.loads(_try_b64_protobuf(blob))
        flat = dict(flatten(obj))
        for p in dec["show"]:
            for k in [k for k in flat if k == p or k.startswith(p + ".")][:12]:
                label = next((v for lp, v in dec.get("labels", {}).items() if k == lp or k.startswith(lp + ".")), "")
                rows.append((f"{dec['field']} (base64 protobuf) > {k}", red(flat[k]), label))
    rows = list(dict.fromkeys(rows))
    lines += ["| Field | Value (redacted) | Canary matched / meaning |", "|---|---|---|"]
    for f, v, m in rows:
        v = v.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{f}` | `{v}` | {m} |")
    return lines


def frida_claim(cl, red: Redactor) -> list[str]:
    for line in open(cl["frida_log"]):
        ev = json.loads(line)
        if ev.get("hook") == cl["hook"] and all(s in json.dumps(ev) for s in cl.get("contains", [])):
            body = ev.get("text") or ev.get("b64", "")
            return [f"- **App:** `{cl['app']}` · Frida log `{Path(cl['frida_log']).name}`",
                    f"- **Hook:** `{ev['hook']}` · algorithm `{ev.get('algorithm', '')}` · plaintext length {ev.get('len')}",
                    "", "Plaintext passed to `Cipher.doFinal` (before encryption, redacted):", "",
                    "```", red(body), "```", "", "Calling code (top of stack):", "",
                    *[f"- `{red(s)}`" for s in ev.get("stack", [])[:5]]]
    raise SystemExit(f"{cl['id']}: no matching Frida event")


def main(argv=None):
    c = Canaries.load("config/canaries.yaml")
    pp = Path("config/redact_private.yaml")  # gitignored; optional, but redact your own IP there
    priv = (yaml.safe_load(pp.read_text()) or {}).get("literals", {}) if pp.exists() else {}
    if not priv:
        print("warning: no config/redact_private.yaml; only generic IP/e-mail redaction applies", file=sys.stderr)
    red = Redactor(c, priv)
    claims = yaml.safe_load(open("config/evidence.yaml"))
    req = pd.read_parquet("data/processed/requests.parquet").set_index("flow_id", drop=False)
    hits = pd.read_csv("results/canary_hits.csv")
    OUT.mkdir(parents=True, exist_ok=True)
    index = ["# Evidence excerpts", "",
             "_Generated by `pipeline/evidence.py` from `config/evidence.yaml`. Canary values are shown as "
             "labelled placeholders; IPs, e-mail addresses, UUIDs, credentials and long opaque strings are "
             "redacted. Do not edit by hand._", "", "| Claim | App | Evidence |", "|---|---|---|"]
    problems = []
    for cl in claims:
        body = frida_claim(cl, red) if "frida_log" in cl else request_claim(cl, req, hits, red)
        text = "\n".join([f"# {cl['title']}", "", f"**Claim.** {cl['claim']}", "", *body, "",
                          *( [f"**Note.** {cl['note']}", ""] if cl.get("note") else [])])
        problems += [f"{cl['id']}: {p}" for p in red.check(text)]
        (OUT / f"{cl['id']}.md").write_text(text)
        index.append(f"| {cl['title']} | `{cl.get('app') or req.loc[cl['flow_id'], 'app']}` | [{cl['id']}]({cl['id']}.md) |")
    (OUT / "README.md").write_text("\n".join(index) + "\n")
    if problems:
        for p in problems:
            print("LEAK", p, file=sys.stderr)
        for f in OUT.glob("*.md"):
            f.unlink()
        raise SystemExit("redaction check failed: outputs deleted")
    print(f"{len(claims)} evidence files -> {OUT}/ (redaction check passed)")


if __name__ == "__main__":
    main(sys.argv)
