# AdTech traffic toolkit (Android)

A reproducible toolkit for observing **what ad-supported Android apps send off the phone, and to whom**:
the advertising ID, precise location and device state, in plain, encoded or hashed form, attributed to
the companies that receive them.

It is the method behind a pilot study of ad-supported apps popular in Colombia and the SWANA region.
**This repository holds the method and the code only.** The app sample, the captured traffic and the
findings are not published here.

## How it works
1. **Canaries.** A rooted Android emulator is seeded with known values: an advertising ID, a GPS
   position in a public park, and distinctive device state (battery 73 %, brightness 137/255, a fixed
   accelerometer reading). No real person's data is involved.
2. **Capture.** Each app runs for a short scripted session while mitmproxy (with a system-level CA)
   records all HTTPS traffic. AppOps, sensor listeners and screenshots are saved alongside. Frida is
   used where an app encrypts data before TLS.
3. **Detect.** Every request is searched for the canaries in every form software uses: plain, URL
   encoding, base64, MD5/SHA-1/SHA-256, rounded or truncated coordinates, geohash, binary integers
   and floats inside protobuf.
4. **Attribute.** Each domain is mapped to its owner (manual evidence first, then DuckDuckGo Tracker
   Radar and Exodus signatures; cloud hosting is never counted as the recipient), and system traffic is
   separated with an idle-device baseline.
5. **Compare and document.** Observations are compared with each app's Google Play *Data safety*
   declaration, and every claim gets a redacted evidence excerpt generated from the raw request.

Details, design decisions and limitations: [docs/methodology.md](docs/methodology.md).

## Requirements
- macOS or Linux host, Android SDK command-line tools and an emulator image `android-33;google_apis`
  (not `google_apis_playstore`, which cannot be rooted)
- Python 3.12 (`python -m venv .venv && .venv/bin/pip install -r requirements.txt`)
- mitmproxy (installed by requirements), optionally Frida and Docker (for the Exodus scan)

## Quick start
```bash
source scripts/env.sh                                   # SDK paths
.venv/bin/mitmdump                                      # once, to create the mitmproxy CA; Ctrl-C
scripts/setup_ca.sh                                     # system CA + emulator proxy
cp config/canaries.example.yaml config/canaries.yaml    # fill in your emulator's values (gitignored)
cp config/domain_owners.example.yaml config/domain_owners.yaml
adb emu avd snapshot save clean                         # after installing the apps, unlaunched

scripts/capture.sh com.example.app baseline             # one session -> data/raw/ + data/sessions.csv
scripts/idle_capture.sh 5                               # idle baseline, no app
scripts/pull_android_ids.sh                             # per-app Android IDs (gitignored)

.venv/bin/python -m pipeline.parse                      # -> data/processed/requests.parquet
.venv/bin/python -m pipeline.detect                     # -> results/canary_hits.csv
.venv/bin/python -m pipeline.device_access              # -> results/device_access.csv
.venv/bin/python -m pipeline.domain_map                 # -> results/domain_map.csv
.venv/bin/python -m pipeline.findings                   # -> results/findings.csv / .md
.venv/bin/python -m pipeline.app_summary                # -> results/app_summary.csv, network.json
.venv/bin/python -m pipeline.evidence                   # -> results/evidence/*.md (redacted)
.venv/bin/python -m pytest                              # detector and redactor tests
```
Static analysis (optional): `scripts/exodus_scan.sh` runs Exodus Privacy's standalone scanner offline
on each APK; `pipeline/namespaces.py` lists SDK namespaces that no Exodus signature covers.

## Layout
| Path | Contents |
|---|---|
| `pipeline/` | parsing, canary detection, device access, domain map, findings, evidence redaction |
| `scripts/` | emulator CA setup, capture and idle capture, APK install checks, Exodus scan |
| `scripts/frida/hooks.js` | Frida hooks: pre-encryption plaintext, location / advertising-ID reads with stack traces, pinning bypass |
| `config/*.example.yaml` | templates for canaries, domain owners, evidence claims, manual observations |
| `config/*.json` | dated copies of Exodus tracker signatures and DuckDuckGo Tracker Radar |
| `tests/` | unit tests for the detector, domain map and redactor |

## Safety and ethics
- Emulator and test accounts only; canary values only. Ads are never clicked.
- Raw captures (`.mitm`), the request table, APKs, Frida logs and the real canary configuration are
  gitignored: they contain the operator's IP address and session tokens. Only redacted excerpts produced
  by `pipeline/evidence.py`, which checks its own output, should ever leave the machine.
- Put your public IP and anything derived from it in `config/redact_private.yaml` (gitignored) as
  `literals: {"<value>": "<label>"}` before generating evidence.
