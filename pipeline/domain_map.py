"""T4.2 Domain map: who owns each registrable domain seen in the captures, and on what evidence.

Layers, first match wins (the `source` column says which one decided):
  1. manual        config/domain_owners.yaml `manual` (OSINT with written evidence) and `first_party`
  2. publisher     news/content sites loaded inside an app (news aggregators), `publisher_content`
  3. hosting       shared cloud/CDN (`hosting`): owner = infrastructure provider, not the data recipient
  3b. v1          the curated map of 2026-12-05 (config/domain_map_v1_recovered.csv: company names,
                 parent, HQ country, role), recovered after this script overwrote the original file
  4. ddg           DuckDuckGo Tracker Radar entity map (config/ddg_entity_map_<date>.json)
  5. exodus        Exodus Privacy tracker network signatures (config/exodus_trackers_<date>.json)
  -  unmapped

`idle_requests` counts requests to the domain in the idle baseline (app "none": no app opened).
A domain seen while idle is (also) Android / Google Play services background traffic, so its
requests during a session cannot all be attributed to the app (flag `seen_idle`).

Output: results/domain_map.csv (one row per domain; columns domain/company/parent/hq_country/category/
party/confidence are the ones pipeline.detect and pipeline.findings read) and a coverage summary on stdout:
share of THIRD-PARTY app-session requests (not first party, not idle-only system) with a named owner.
"""
import glob, json, re, sys
from pathlib import Path
import pandas as pd, yaml

REQ = "data/processed/requests.parquet"
OUT = "results/domain_map.csv"


def latest(pattern):
    files = sorted(glob.glob(pattern))
    if not files:
        sys.exit(f"missing {pattern}")
    return files[-1]


def load_layers():
    p = Path("config/domain_owners.yaml")
    cfg = yaml.safe_load(open(p if p.exists() else "config/domain_owners.example.yaml"))
    ddg_file = latest("config/ddg_entity_map_*.json")
    ent = json.load(open(ddg_file))
    ddg = {d: v.get("displayName") or n for n, v in ent.items() for d in v.get("properties", [])}
    exo_file = latest("config/exodus_trackers_*.json")
    exo = [(t["name"], re.compile(t["network_signature"]))
           for t in json.load(open(exo_file))["trackers"].values() if t.get("network_signature")]
    cat = {o: c for c, owners in cfg["categories"].items() for o in owners}
    return cfg, ddg, exo, cat, ddg_file, exo_file


def classify(domain, apps, cfg, ddg, exo, cat):
    if domain in cfg.get("host_overrides", {}):
        h = cfg["host_overrides"][domain]
        return dict(owner=h["owner"], category=h["category"], source="manual", confidence="confirmed",
                    evidence=h["evidence"])
    for app, doms in cfg["first_party"].items():
        if domain in doms:
            note = cfg["manual"].get(domain, {}).get("evidence", f"own domain of {app}")
            return dict(owner=f"{app} (first party)", category="first_party", source="manual",
                        confidence="confirmed", evidence=note)
    if domain in cfg["manual"]:
        m = cfg["manual"][domain]
        return dict(owner=m["owner"], category=m["category"], source="manual",
                    confidence=m["confidence"], evidence=m["evidence"])
    if domain in cfg["publisher_content"]:
        o = ddg.get(domain, domain)
        return dict(owner=o, category="publisher_content", source="manual", confidence="confirmed",
                    evidence="news/content site loaded inside the app")
    if domain in cfg["hosting"]:
        return dict(owner=ddg.get(domain, "cloud provider"), category="hosting", source="manual",
                    confidence="confirmed", evidence="shared cloud/CDN; recipient = the calling app/SDK")
    if domain in ddg:
        o = ddg[domain]
        c = cfg["domain_categories"].get(domain) or cat.get(o, "other")
        return dict(owner=o, category=c, source="ddg", confidence="confirmed",
                    evidence="DuckDuckGo Tracker Radar entity map")
    for name, rx in exo:
        if rx.search(domain):
            return dict(owner=name, category=cfg["domain_categories"].get(domain, "tracker"),
                        source="exodus", confidence="confirmed",
                        evidence="Exodus Privacy network signature")
    return dict(owner="", category="", source="unmapped", confidence="", evidence="")


CONF = {"confirmed": "high", "likely": "medium", "unknown": "unknown", "": "unknown"}


def merge_v1_and_companies(m, cfg):
    """Fill the columns detect/findings read. Manual OSINT and hosting win over the v1 curation;
    v1 wins over DuckDuckGo/Exodus (its company names are more specific, e.g. 'Vungle (Liftoff)')."""
    v1p = Path("config/domain_map_v1_recovered.csv")  # optional curated layer
    v1 = (pd.read_csv(v1p).fillna("") if v1p.exists() else
          pd.DataFrame(columns=["domain", "company", "parent", "hq_country", "category", "confidence"])).set_index("domain")
    comp = cfg.get("companies", {})
    out = []
    for _, x in m.iterrows():
        d = x.reg_domain
        use_v1 = (d in v1.index and x.source != "manual" and v1.loc[d, "company"] != "unidentified")
        if use_v1:
            v = v1.loc[d]
            company, cat, conf, src = v.company, v.category or x.category, v.confidence or "high", "v1"
            parent, hq = v.parent, v.hq_country
        else:
            company, cat, conf, src = x.owner, x.category, CONF.get(x.confidence, x.confidence), x.source
            parent, hq = "", ""
        info = comp.get(company) or comp.get(x.owner) or {}
        parent = parent or info.get("parent", "")
        hq = hq or info.get("hq", "")
        party = "first" if cat in ("first_party", "app developer") else "third"
        out.append(dict(domain=d, company=company or "", parent=parent, hq_country=hq, category=cat,
                        party=party, confidence=conf, source=src))
    o = pd.DataFrame(out)
    return pd.concat([o, m.drop(columns=["reg_domain", "category", "confidence", "source"])
                       .rename(columns={"owner": "owner_raw"})], axis=1)


def main():
    cfg, ddg, exo, cat, ddg_file, exo_file = load_layers()
    r = pd.read_parquet(REQ, columns=["app", "reg_domain", "host", "flow_id"])
    # a host with a known operator on a shared hosting domain is mapped on its own row
    hosts = cfg.get("host_overrides", {})
    r["reg_domain"] = r.host.where(r.host.isin(hosts.keys()), r.reg_domain)
    idle = r[r.app == "none"].reg_domain.value_counts()
    idle_hosts = set(r[r.app == "none"].host)
    sess = r[r.app != "none"].copy()
    sess["sys"] = sess.host.isin(idle_hosts)
    sys_n = sess.groupby("reg_domain").sys.sum()
    g = sess.groupby("reg_domain").agg(requests=("flow_id", "size"),
                                       n_apps=("app", "nunique"),
                                       apps=("app", lambda s: ";".join(sorted(set(s)))))
    extra = idle.index.difference(g.index)  # seen only while idle
    g = pd.concat([g, pd.DataFrame({"requests": 0, "n_apps": 0, "apps": ""}, index=extra)])
    rows = []
    for d, x in g.iterrows():
        c = classify(d, x.apps, cfg, ddg, exo, cat)
        rows.append(dict(reg_domain=d, requests=int(x.requests), n_apps=int(x.n_apps), apps=x.apps,
                         idle_requests=int(idle.get(d, 0)),
                         session_requests_to_idle_hosts=int(sys_n.get(d, 0)), **c))
    m = pd.DataFrame(rows)
    m = merge_v1_and_companies(m, cfg)
    m["seen_idle"] = m.idle_requests > 0
    m = m.sort_values("requests", ascending=False)
    m.to_csv(OUT, index=False)

    third = m[(m.party == "third") & (m.category != "publisher_content")]
    # hosting does not count as named: the cloud provider is not the party receiving the data
    named = third[(third.company != "") & (third.confidence != "unknown")
                  & ~third.company.str.startswith("unknown") & (third.category != "hosting")]
    print(f"{len(m)} domains -> {OUT}  (ddg: {ddg_file}, exodus: {exo_file})")
    print(f"third-party app-session requests with a named owner: "
          f"{named.requests.sum()}/{third.requests.sum()} = {named.requests.sum()/max(third.requests.sum(),1):.1%}")
    print("by source:", m.groupby("source").requests.sum().to_dict())
    print("by category:", m.groupby("category").requests.sum().sort_values(ascending=False).to_dict())
    print(f"app-session requests to hosts the idle device also contacts (Android/GMS background): "
          f"{int(sess.sys.sum())}/{len(sess)} = {sess.sys.mean():.1%}; hosts: {sorted(idle_hosts)}")
    print("idle domains:", m[m.seen_idle].domain.tolist())


if __name__ == "__main__":
    main()
