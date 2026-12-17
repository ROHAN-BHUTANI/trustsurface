"""F6 CVE mapping, stage 1 (deterministic): product normalisation + version-range matching.

Stage 2 (prerequisite rules) and stage 3 (evidence-bound judge) live in verify.py / ai/judge.py.
Rules-only output is the ablation baseline: every version match is reported as a finding.
"""
import re

from packaging.version import InvalidVersion, Version

from .. import feeds

# our product name -> accepted (NVD vendor, NVD product) pairs (NVD renamed nginx's vendor to f5)
CPE = {
    "apache_httpd": [("apache", "http_server")], "nginx": [("f5", "nginx"), ("nginx", "nginx")], "jquery": [("jquery", "jquery")],
    "php": [("php", "php")], "tomcat": [("apache", "tomcat")], "iis": [("microsoft", "internet_information_services")],
    "wordpress": [("wordpress", "wordpress")], "openresty": [("openresty", "openresty")], "bootstrap": [("getbootstrap", "bootstrap")],
    "lodash": [("lodash", "lodash")], "angular": [("angularjs", "angularjs")], "moment": [("momentjs", "moment")],
}


def parse_version(v: str):
    try:
        return Version(re.sub(r"[^0-9.]", "", v.split("-")[0]) or "0")
    except InvalidVersion:
        return None


def in_range(ver: str, m: dict) -> bool:
    v = parse_version(ver)
    if v is None:
        return False
    vals = [m.get(k) for k in ("version", "start_incl", "start_excl", "end_incl", "end_excl") if m.get(k)]
    if any(not x[0].isdigit() for x in vals):   # e.g. nginx Plus "r22": a different release scheme, skip
        return False
    if m.get("version"):
        mv = parse_version(m["version"])
        return mv is not None and v == mv
    bounds = [("start_incl", lambda a, b: a >= b), ("start_excl", lambda a, b: a > b),
              ("end_incl", lambda a, b: a <= b), ("end_excl", lambda a, b: a < b)]
    has = False
    for key, ok in bounds:
        if m.get(key):
            has = True
            b = parse_version(m[key])
            if b is None or not ok(v, b):
                return False
    return has


def candidates_for(product: str, version: str | None):
    """Return [{cve, record, exact}] for version-range matches."""
    if product not in CPE or not version:
        return []
    pairs = set(CPE[product])
    out = []
    for cve_id, rec in feeds.load()["cves"].items():
        for m in rec["matches"]:
            if (m["vendor"], m["product"]) in pairs and in_range(version, m):
                out.append({"cve": cve_id, "record": rec, "match": m})
                break
    return out


def enrich(cve_id: str):
    f = feeds.load()
    k = f["kev"].get(cve_id)
    e = f["epss"].get(cve_id)
    return {"kev": bool(k), "kev_info": k, "epss": e["epss"] if e else None, "epss_percentile": e["percentile"] if e else None}
