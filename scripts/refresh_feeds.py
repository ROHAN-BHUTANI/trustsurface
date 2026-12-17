"""Refresh the local vulnerability feeds from the real public sources and write them to feeds/.

  CISA KEV  : https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  NVD 2.0   : CVE records, CVSS, affected CPE ranges (curated list of CVEs relevant to the lab technologies)
  FIRST EPSS: exploit prediction scores
  OSV       : advisories for package versions found in exposed manifests

The platform reads only these files at scan time (offline-capable). Nothing in them is typed by hand.
Run:  python scripts/refresh_feeds.py            (NVD allows ~5 requests / 30 s without a key; the script paces itself)
"""
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "feeds"
OUT.mkdir(exist_ok=True)
UA = {"User-Agent": "TrustSurface-feed-refresh/1.0"}

CURATED = [
    # Apache HTTP Server
    "CVE-2021-41773", "CVE-2021-42013", "CVE-2021-44790", "CVE-2021-40438",
    # nginx
    "CVE-2021-23017", "CVE-2022-41741", "CVE-2022-41742", "CVE-2019-9511", "CVE-2019-9513", "CVE-2019-9516",
    "CVE-2018-16843", "CVE-2018-16844", "CVE-2018-16845",
    # jQuery
    "CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358",
    # PHP, Tomcat
    "CVE-2019-11043", "CVE-2020-1938", "CVE-2020-9484",
]
OSV_QUERIES = [("npm", "lodash", "4.17.15"), ("npm", "minimist", "1.2.0"), ("npm", "express", "4.16.0")]


def get_json(url, **kw):
    r = requests.get(url, headers=UA, timeout=60, **kw)
    r.raise_for_status()
    return r.json()


def kev():
    j = get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    out = {v["cveID"]: {"product": v.get("product"), "vendor": v.get("vendorProject"), "date_added": v.get("dateAdded"),
                        "ransomware": v.get("knownRansomwareCampaignUse")} for v in j["vulnerabilities"]}
    return {"catalog_version": j.get("catalogVersion"), "date_released": j.get("dateReleased"), "entries": out}


def nvd(cve):
    for attempt in range(4):
        r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve}, headers=UA, timeout=60)
        if r.status_code == 200:
            break
        time.sleep(10 * (attempt + 1))
    else:
        raise RuntimeError(f"NVD failed for {cve}: {r.status_code}")
    v = r.json()["vulnerabilities"][0]["cve"]
    desc = next((d["value"] for d in v["descriptions"] if d["lang"] == "en"), "")
    cvss = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if v.get("metrics", {}).get(key):
            cvss = v["metrics"][key][0]["cvssData"]["baseScore"]
            break
    matches = []
    for conf in v.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m["criteria"].split(":")
                matches.append({"vendor": parts[3], "product": parts[4], "version": parts[5] if parts[5] not in ("*", "-") else None,
                                "start_incl": m.get("versionStartIncluding"), "start_excl": m.get("versionStartExcluding"),
                                "end_incl": m.get("versionEndIncluding"), "end_excl": m.get("versionEndExcluding")})
    return {"id": cve, "description": desc, "cvss": cvss, "published": v.get("published"), "matches": matches}


def epss(cves):
    out = {}
    cves = sorted(set(cves))
    for i in range(0, len(cves), 50):
        j = get_json("https://api.first.org/data/v1/epss", params={"cve": ",".join(cves[i:i + 50])})
        for row in j.get("data", []):
            out[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]), "date": row.get("date")}
    return out


def osv(eco, name, ver):
    r = requests.post("https://api.osv.dev/v1/query", json={"package": {"name": name, "ecosystem": eco}, "version": ver}, headers=UA, timeout=60)
    r.raise_for_status()
    vulns = []
    for v in r.json().get("vulns", []):
        vulns.append({"id": v["id"], "aliases": v.get("aliases", []), "summary": v.get("summary", ""),
                      "severity": (v.get("database_specific") or {}).get("severity"),
                      "modified": v.get("modified")})
    return {"key": f"{eco}:{name}@{ver}", "vulns": vulns}


if __name__ == "__main__":
    meta = {"fetched_at": datetime.now(timezone.utc).isoformat(), "sources": ["CISA KEV", "NVD 2.0", "FIRST EPSS", "OSV"]}
    print("KEV ...", flush=True)
    k = kev()
    (OUT / "kev.json").write_text(json.dumps(k), encoding="utf-8")
    print(f"  {len(k['entries'])} entries, catalog {k['catalog_version']}", flush=True)
    print("OSV ...", flush=True)
    osv_cache = {}
    for q in OSV_QUERIES:
        r = osv(*q)
        osv_cache[r["key"]] = r["vulns"]
        print(f"  {r['key']}: {len(r['vulns'])} advisories", flush=True)
    (OUT / "osv_cache.json").write_text(json.dumps(osv_cache, indent=1), encoding="utf-8")
    print("NVD ...", flush=True)
    recs = {}
    for c in CURATED:
        recs[c] = nvd(c)
        print(f"  {c}: cvss={recs[c]['cvss']} matches={len(recs[c]['matches'])}", flush=True)
        time.sleep(6.5)
    (OUT / "cves.json").write_text(json.dumps(recs, indent=1), encoding="utf-8")
    alias_cves = {a for vs in osv_cache.values() for v in vs for a in v["aliases"] if a.startswith("CVE-")}
    print("EPSS ...", flush=True)
    e = epss(list(recs) + list(alias_cves))
    (OUT / "epss.json").write_text(json.dumps(e), encoding="utf-8")
    meta["counts"] = {"kev": len(k["entries"]), "cves": len(recs), "epss": len(e), "osv_queries": len(osv_cache)}
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    print("done", meta["counts"])
