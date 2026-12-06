"""T4.4 - One row per app answering RQ1-RQ3, plus what the app declares in Google Play's Data safety section.

    python -m pipeline.app_summary  -> results/app_summary.csv, results/app_summary.md, results/network.json

Inputs: results/findings.csv (canary recipients), results/static_summary.csv (RQ1, Exodus scan),
data/apps.csv (Data safety declarations), data/sessions.csv (conditions run; excluded sessions dropped),
config/manual_observations.yaml (evidence the detector cannot see), results/domain_map.csv.

Data safety wording: Play counts data an SDK sends off the device as "collected"; "shared" excludes
transfers to service providers acting for the developer. The `declared_vs_observed` column states the
facts side by side; whether a recipient is a service provider is NOT decided here.
"""
import json
import pandas as pd, yaml

DATA_KIND = {"Advertising ID": "gaid", "Location (planted GPS)": "location", "Battery level": "device",
             "Screen brightness": "device", "Volume level": "device", "Accelerometer reading": "device",
             "Build fingerprint": "fingerprint", "E-mail address (test account)": "email"}


def short(pkg, titles):
    return titles.get(pkg, pkg)


def load():
    f = pd.read_csv("results/findings.csv").fillna("")
    f = f[f.app != "none"]
    man = pd.DataFrame(yaml.safe_load(open("config/manual_observations.yaml")))
    man = man.rename(columns={"form": "forms"})
    man["party"] = ["first" if "(first party)" in c else "third" for c in man.company]
    man["requests"] = 0
    man["source"] = "manual"
    f["source"] = "canary"
    f = pd.concat([f, man], ignore_index=True).fillna("")
    f["kind"] = f.data.map(DATA_KIND).fillna("other")
    return f


def summary(f):
    apps = pd.read_csv("data/apps.csv").fillna("")
    apps = apps[apps.role == "sample"] if "role" in apps else apps
    st = pd.read_csv("results/static_summary.csv").fillna("").set_index("package")
    ses = pd.read_csv("data/sessions.csv").fillna("")
    ses = ses[(ses.app != "none") & ~ses.issues.str.contains("EXCLUDED")]
    rows = []
    third = f[f.party == "third"]
    for _, a in apps.iterrows():
        p = a.package
        if p not in set(ses.app):
            continue
        t = third[third.app == p]
        rec = lambda k: "; ".join(sorted(set(t[t.kind == k].company)))
        hashed = "; ".join(sorted({f"{r.company}: {r.forms}" for r in t.itertuples()
                                   if r.kind == "gaid" and any(x in r.forms for x in ("MD5", "SHA"))}))
        gaid, loc, dev = rec("gaid"), rec("location"), rec("device")
        notes = []
        if a.declared_location_shared == "no" and loc:
            notes.append(f"declares location NOT shared; precise location sent to third party: {loc}")
        if a.declared_location_collected == "no" and (loc or not f[(f.app == p) & (f.kind == "location")].empty):
            notes.append("declares location NOT collected; location left the device")
        if a.declared_device_ids_shared == "no" and gaid:
            notes.append(f"declares device IDs NOT shared; advertising ID sent to {len(set(t[t.kind=='gaid'].company))} third parties")
        if a.declared_device_ids_collected == "no" and gaid:
            notes.append("declares device IDs NOT collected; advertising ID left the device via SDKs")
        s = st.loc[p] if p in st.index else {}
        rows.append(dict(
            app=a.app_title, package=p,
            conditions="; ".join(sorted(set(ses[ses.app == p].condition))),
            frida="y" if (ses[ses.app == p].frida_used == "y").any() else "n",
            static_trackers=s.get("n_trackers", ""), static_ad_trackers=s.get("n_ads", ""),
            gaid_recipients=gaid, n_gaid_recipients=len(set(t[t.kind == "gaid"].company)),
            location_recipients_third=loc,
            location_first_party="y" if not f[(f.app == p) & (f.kind == "location") & (f.party == "first")].empty else "n",
            device_state_recipients=dev, email_recipients=rec("email"),
            gaid_hashed_forms=hashed,
            declared_location_shared=a.declared_location_shared, declared_location_collected=a.declared_location_collected,
            declared_device_ids_shared=a.declared_device_ids_shared, declared_device_ids_collected=a.declared_device_ids_collected,
            declared_vs_observed=" | ".join(notes)))
    return pd.DataFrame(rows)


def network(f, titles):
    dm = pd.read_csv("results/domain_map.csv").fillna("")
    meta = dm.drop_duplicates("company").set_index("company")[["parent", "hq_country", "category"]].to_dict("index")
    nodes, links = {}, {}
    for r in f[f.kind.isin(["gaid", "location", "device", "email"])].itertuples():
        a = short(r.app, titles)
        nodes[a] = dict(id=a, type="app", package=r.app)
        c = r.company.replace(f"{r.app} (first party)", f"{a} (own servers)")
        m = meta.get(r.company, {})
        nodes.setdefault(c, dict(id=c, type="first_party" if r.party == "first" else "company",
                                 parent=m.get("parent", ""), country=m.get("hq_country", ""),
                                 category=m.get("category", "")))
        k = (a, c)
        L = links.setdefault(k, dict(source=a, target=c, kinds=set(), details=[], requests=0))
        L["kinds"].add(r.kind)
        L["details"].append(f"{r.data}: {r.forms}")
        L["requests"] += int(r.requests or 0)
    for L in links.values():
        L["kinds"] = sorted(L["kinds"]); L["details"] = sorted(set(L["details"]))
    return dict(nodes=list(nodes.values()), links=list(links.values()))


def to_md(s):
    cols = ["app", "conditions", "static_trackers", "gaid_recipients", "location_recipients_third",
            "device_state_recipients", "email_recipients", "gaid_hashed_forms", "declared_vs_observed"]
    out = ["# T4.4 App summary", "", "_Generated by `pipeline/app_summary.py`. Do not edit by hand._", "",
           "Recipients are third parties only. Play's 'shared' excludes service providers acting for the "
           "developer; the last column states declaration and observation side by side, it does not decide "
           "which recipients are service providers.", "",
           "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in s.itertuples():
        out.append("| " + " | ".join(str(getattr(r, c)) or "-" for c in cols) + " |")
    return "\n".join(out) + "\n"


def main():
    f = load()
    titles = pd.read_csv("data/apps.csv").set_index("package").app_title.to_dict()
    titles = {k: v.split(":")[0].split(" - ")[0].strip() for k, v in titles.items()}
    s = summary(f)
    s.to_csv("results/app_summary.csv", index=False)
    open("results/app_summary.md", "w").write(to_md(s))
    json.dump(network(f, titles), open("results/network.json", "w"), indent=1)
    print(f"{len(s)} apps -> results/app_summary.csv/.md; graph -> results/network.json")
    print(s[["app", "n_gaid_recipients", "location_recipients_third", "declared_vs_observed"]].to_string(max_colwidth=90))


if __name__ == "__main__":
    main()
