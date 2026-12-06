# Methodology

How the toolkit observes what ad-supported Android apps send off the phone. This is the method only; the
app sample and the findings of the pilot are not part of this repository.

## Research questions
1. Which third-party SDKs are embedded in popular ad-supported Android apps?
2. Which apps transmit the Google Advertising ID (GAID), precise location, or both, and to which companies?
3. Are identifiers sent in plain form, encoded (URL/base64) or hashed (MD5/SHA-1/SHA-256)?
4. How does that change when the location permission is denied or the advertising ID is deleted? (stretch)

## Principle: canaries
The test phone is seeded with **known, distinctive values** ("canaries") before each session. Every
intercepted request is then searched for those values in all the forms software uses to transmit them.
A match is direct evidence that a value left the phone, and where it went. No real person's data is
involved: the device, accounts and values are synthetic.

| Canary | Planted value | Matched forms |
|---|---|---|
| Advertising ID | the emulator's GAID | plain, no dashes, upper case, URL-encoded, base64, MD5/SHA-1/SHA-256 of lower- and upper-case forms |
| Location | a fixed point in a public park (never a home) | decimal degrees truncated or rounded at >= 2 decimals (lat **and** lon in one request), geohash (>= 6 shared characters), int32 x10^5/6/7 and float32/64 in binary bodies, both byte orders |
| Device state | battery 73 %, brightness 137/255, volume 7/15, a fixed accelerometer triple | raw value, fraction, percent; scalars only when the field name says what they are (or, in schema-less protobuf, when two different device canaries share one message) |
| Device strings | model, build fingerprint, per-app Android ID (SSAID) | plain, URL-encoded, base64 |

Base64 blobs are decoded and searched again; JSON serialised inside string values is flattened; base64 that
decodes to binary is parsed as protobuf.

**Planting the location exactly.** `adb emu geo fix` sends NMEA degrees+minutes with four minute-decimals
and truncates after a floating-point multiply, so the typed value is not the delivered one. The planted
value is nudged into the right 0.0001' bucket and the config holds the value apps actually receive
(checked with `dumpsys location`).

## Environment
| Item | Value |
|---|---|
| Host | macOS, Apple Silicon |
| Emulator | Android 13 (API 33) `google_apis` arm64 image, rooted (`adb root`), Play services preinstalled |
| Interception | mitmproxy 12, CA installed as a **system** CA via a tmpfs overlay on `/system/etc/security/cacerts` (SELinux stays enforcing); emulator proxy `10.0.2.2:8080` |
| Instrumentation | Frida 17 (frida-server on the emulator), only for specific questions |
| Static analysis | Exodus Privacy standalone (Docker, offline) + `dexdump` class lists |
| Snapshots | a `clean` snapshot with CA, canaries and apps installed but never launched |

## Session protocol
1. Restore the `clean` snapshot; `scripts/capture.sh <package> <condition>` re-plants every canary,
   starts mitmdump and launches the app.
2. The operator follows a short scripted path per app (about 5 minutes) as a normal user would.
   Consent dialogs are accepted with the default button. **Ads are never tapped** (a click is billed to an
   advertiser and starts attribution chains); rewarded ads are watched to the end when offered.
3. Every 20 s the script samples sensor listeners and takes a screenshot; at the end it saves AppOps
   (OS-logged permission use), granted permissions and the mitmdump log (refused TLS handshakes reveal
   certificate pinning).
4. Conditions: `baseline` (answer prompts as a user would), `noloc` (deny location), `nogaid` (advertising
   ID deleted), `pregrant` (permission granted before launch; a capability test, reported separately).
5. An **idle baseline** (`scripts/idle_capture.sh`, no app opened) records the operating system's own
   background traffic, so it is not attributed to apps.

**Frida** (`FRIDA=1 scripts/capture.sh ...`) spawns the app with `scripts/frida/hooks.js`:
`Cipher.doFinal` in encrypt mode (plaintext of app-layer encryption that TLS interception cannot see),
location and advertising-ID reads with stack traces (which SDK asked), and pinning bypasses. Some SDKs
detect instrumentation, so Frida sessions are flagged and never pooled with plain ones.

## Analysis pipeline
```
captures (.mitm) -> parse -> detect -> domain_map -> findings -> app_summary -> evidence
```
- `pipeline/parse.py`: every flow into one table (host, registrable domain, path, query, headers, decoded
  body: JSON, form, gzip, protobuf without schema; the raw bytes of opaque bodies are kept).
- `pipeline/detect.py` + `canaries.py`: canary matching as above, one row per hit with the field path.
- `pipeline/device_access.py`: AppOps, sensor listeners and permissions per session.
- `pipeline/domain_map.py`: who owns each domain, first match wins, with the source recorded:
  manual evidence (APK code references via `dexdump`, RDAP, published research) -> shared hosting
  (cloud/CDN: never counted as a named recipient) -> DuckDuckGo Tracker Radar entity map -> Exodus
  network signatures. Hosts contacted by the idle device are flagged as system traffic.
- `pipeline/findings.py`, `app_summary.py`: app x company x data type, compared with the app's Google Play
  Data safety declaration. Play's "shared" excludes service providers, so a difference is reported as a
  discrepancy to examine, not as proof of a false declaration.
- `pipeline/evidence.py`: one redacted excerpt per claim (see Redaction).
- `scripts/build_network_page.py`: an interactive apps-to-recipients network.

## Redaction
Captures contain the operator's public IP and session tokens. Nothing raw is published. Excerpts replace
canary values with labelled placeholders, redact operator-identifying literals listed in a gitignored file
(public IP, IP-derived postal code and coordinates), all IP and e-mail addresses, UUIDs, credential-like
fields and long opaque strings, and the raw integer next to any redacted protobuf number. The build scans
its own output and deletes it if any forbidden value survives. Raw captures, APKs and canary configs are
gitignored.

## Ethics
Emulator and test accounts only; no real user data; ads never clicked; no circumvention of rate limits or
anti-scraping on third-party services; findings described factually, without claims about what recipients
do with data unless a source says so.

## Limitations
1. Client side only: server-to-server bidding and broker activity are invisible unless returned to the device.
2. Small, purposive sample; results describe specific app versions on specific dates.
3. Short foreground sessions on an emulator; some SDKs detect emulators; background collection is not covered.
4. Ad auctions vary between sessions: absence of a company is not proof it never receives data.
5. App-layer encryption, pinning and schema-less binary formats limit detection (Frida mitigates some).
6. Domain ownership rests on public sources with stated confidence.
7. The public IP reveals approximate location to every server; findings separate planted GPS from IP-derived location.
8. A fixed advertising ID lets ad profiles accumulate across sessions.
