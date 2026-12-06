// Frida hooks for a capture session (loaded by scripts/capture.sh when FRIDA=1).
// Each event is one JSON line: {t, hook, ..., stack}. The stack names the Java classes that made
// the call, which is how an event is attributed to an SDK (e.g. com.facebook.ads..., com.appsflyer...).
//
// What is hooked and why:
//   cipher      javax.crypto.Cipher.doFinal in ENCRYPT mode: the plaintext BEFORE app-layer
//               encryption (e.g. a location payload encrypted in the app), which TLS interception cannot see.
//   location    android.location.Location.getLatitude: which code reads the device location.
//   gaid        AdvertisingIdClient.Info.getId (and the GMS internal class): which code reads the GAID.
//   android_id  Settings.Secure.getString(..., "android_id").
//   pinning     OkHttp3 CertificatePinner.check and TrustManagerImpl.verifyChain are made to accept
//               our CA, so pinned connections become visible. Logged each time a check is bypassed.
// Plaintext is truncated to 4 KB per event.

const MAX = 4096;
const seen = {};

function log(hook, extra, withStack) {
  const ev = Object.assign({ t: Date.now(), hook: hook }, extra);
  if (withStack !== false) ev.stack = stack();
  console.log(JSON.stringify(ev));
}

function stack() {
  const Log = Java.use("android.util.Log"), Ex = Java.use("java.lang.Exception");
  return Log.getStackTraceString(Ex.$new()).split("\n").slice(2, 14).map(s => s.trim().replace(/^at /, ""));
}

// Log a (hook, caller) pair at most a few times: getLatitude can be called thousands of times.
function once(key, n) { seen[key] = (seen[key] || 0) + 1; return seen[key] <= (n || 3); }

function bytesToText(arr) {
  if (arr === null) return null;
  const n = Math.min(arr.length, MAX);
  let printable = 0, s = "";
  for (let i = 0; i < n; i++) {
    const b = arr[i] & 0xff;
    if ((b >= 0x20 && b < 0x7f) || b === 0x0a || b === 0x0d || b === 0x09) printable++;
    s += String.fromCharCode(b);
  }
  if (printable / Math.max(n, 1) > 0.9) return { text: s, len: arr.length };
  const B64 = Java.use("android.util.Base64");
  return { b64: B64.encodeToString(arr, 2 /* NO_WRAP */).slice(0, MAX), len: arr.length };
}

// App/SDK classes (GAID client, OkHttp) may not be loadable yet when the app is spawned:
// retry every 2 s for up to 60 s, then report the failure.
function tryHook(name, fn, retries) {
  try { fn(); console.log(JSON.stringify({ t: Date.now(), hook: "_installed", name: name })); }
  catch (e) {
    if (retries > 0) setTimeout(() => Java.perform(() => tryHook(name, fn, retries - 1)), 2000);
    else console.log(JSON.stringify({ t: Date.now(), hook: "_failed", name: name, error: String(e).slice(0, 160) }));
  }
}

Java.perform(() => {
  const ENCRYPT = 1;

  tryHook("cipher", () => {
    const Cipher = Java.use("javax.crypto.Cipher");
    const mode = {};  // Cipher object hashCode -> opmode set in init()
    Cipher.init.overloads.forEach(ov => {
      ov.implementation = function () {
        mode[this.hashCode()] = arguments[0];
        return ov.apply(this, arguments);
      };
    });
    // doFinal(byte[]) and doFinal(byte[], int, int): the whole plaintext in one call
    ["[B", "[B,int,int"].forEach(sig => {
      const ov = Cipher.doFinal.overload.apply(Cipher.doFinal, sig.split(","));
      ov.implementation = function () {
        if (mode[this.hashCode()] === ENCRYPT && arguments[0] !== null) {
          let buf = arguments[0];
          if (arguments.length === 3) buf = Java.array("byte", Array.from(buf).slice(arguments[1], arguments[1] + arguments[2]));
          log("cipher", Object.assign({ algorithm: this.getAlgorithm() }, bytesToText(buf)));
        }
        return ov.apply(this, arguments);
      };
    });
  });

  tryHook("location", () => {
    const Loc = Java.use("android.location.Location");
    Loc.getLatitude.implementation = function () {
      const v = this.getLatitude();
      const st = stack();
      const caller = st.find(s => !s.startsWith("android.") && !s.startsWith("java.")) || st[0];
      if (once("loc:" + caller)) log("location", { lat: v, lon: this.getLongitude(), provider: this.getProvider(), caller: caller }, false);
      return v;
    };
  });

  tryHook("gaid", () => {
    const names = ["com.google.android.gms.ads.identifier.AdvertisingIdClient$Info"];
    names.forEach(n => {
      const Info = Java.use(n);
      Info.getId.implementation = function () {
        const v = this.getId();
        const st = stack();
        const caller = st.find(s => !s.startsWith("com.google.android.gms.ads.identifier")) || st[0];
        if (once("gaid:" + caller)) log("gaid", { caller: caller, stack: st }, false);
        return v;
      };
    });
  }, 30);

  tryHook("android_id", () => {
    const Sec = Java.use("android.provider.Settings$Secure");
    Sec.getString.overload("android.content.ContentResolver", "java.lang.String").implementation = function (cr, key) {
      const v = this.getString(cr, key);
      if (key === "android_id") {
        const st = stack();
        const caller = st.find(s => !s.startsWith("android.")) || st[0];
        if (once("aid:" + caller)) log("android_id", { caller: caller, stack: st }, false);
      }
      return v;
    };
  });

  tryHook("pinning:conscrypt", () => {
    const TM = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TM.verifyChain.implementation = function (untrusted, trustAnchorChain, host, clientAuth, ocsp, tls) {
      return untrusted;  // our CA is a system CA, so this only matters for app-level checks
    };
  });

  tryHook("pinning:okhttp3", () => {
    const CP = Java.use("okhttp3.CertificatePinner");
    CP.check.overloads.forEach(ov => {
      ov.implementation = function (host) {
        if (once("pin:" + host, 1)) log("pinning_bypassed", { host: String(host), lib: "okhttp3" }, false);
      };
    });
  }, 30);
});
