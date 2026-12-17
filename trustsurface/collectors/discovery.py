"""F1 discovery: passive sources only (CT, DNS, RDAP, Wayback). No target is contacted here."""
import re

MULTI_TLD = {"co.in", "org.in", "net.in", "gov.in", "ac.in", "com.au", "co.uk", "com.sg", "co.jp"}


def apex_of(name: str) -> str:
    parts = name.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_TLD:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def org_keywords(org_name: str, domains) -> list:
    kws = set()
    slug = re.sub(r"[^a-z0-9]+", "-", re.sub(r"\b(ltd|limited|pvt|private|inc|llc|bank)\b", "", org_name.lower())).strip("-")
    full = re.sub(r"[^a-z0-9]+", "-", org_name.lower().replace(" ltd", "")).strip("-")
    for k in (slug, full, slug.replace("-", "")):
        if len(k) >= 4:
            kws.add(k)
    for d in domains:
        lab = d.split(".")[0]
        if len(lab) >= 4:
            kws.add(lab.split("-old")[0])
    return sorted(kws)


def _clean(name: str):
    n = name.strip().lower().lstrip("*.").rstrip(".")
    return n if re.fullmatch(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?", n or "") and "." in n else None


def new_candidate(cands, name, source, ev_id=None):
    c = cands.setdefault(name, {"name": name, "sources": [], "ev": [], "certs": [], "dns": {}, "ips": [], "cname": [],
                                "rdap_domain": None, "rdap_ip": None, "historical": False})
    if source not in c["sources"]:
        c["sources"].append(source)
    if ev_id and ev_id not in c["ev"]:
        c["ev"].append(ev_id)
    return c


def resolve(ctx, cands, only=None):
    """DNS + RDAP for candidates (all, or only the named subset). Caches by apex/IP in ctx.cache."""
    tr = ctx.transport
    seen_apex = ctx.cache.setdefault("rdap_apex", {})
    seen_ip = ctx.cache.setdefault("rdap_ip", {})
    for name, c in cands.items():
        if only is not None and name not in only:
            continue
        rec = tr.dns(name)
        c["dns"] = rec
        if rec:
            c["ev"].append(ctx.evidence("dns", "records", name, rec))
            c["ips"] = rec.get("A", []) + rec.get("AAAA", [])
            c["cname"] = [x.rstrip(".") for x in rec.get("CNAME", [])]
        c["historical"] = ("wayback" in c["sources"]) and not (c["ips"] or c["cname"])
        apex = apex_of(name)
        if apex not in seen_apex:
            r = tr.rdap_domain(apex)
            seen_apex[apex] = (r, ctx.evidence("rdap", "domain", apex, r or {"error": "no rdap record"}))
        c["rdap_domain"], ev = seen_apex[apex]
        c["ev"].append(ev)
        for ip in c["ips"][:1]:
            if ip not in seen_ip:
                r = tr.rdap_ip(ip)
                seen_ip[ip] = (r, ctx.evidence("rdap", "ip", ip, r or {"error": "no rdap record"}))
            c["rdap_ip"], ev = seen_ip[ip]
            c["ev"].append(ev)


def discover(ctx) -> dict:
    tr, gate = ctx.transport, ctx.gate
    cands: dict = {}
    for d in gate.domains:
        new_candidate(cands, d, "scope_seed")

    # Certificate transparency: seed domains, then org keywords (finds lookalikes, which attribution must reject).
    for d in gate.domains:
        for cert in tr.ct_search(d):
            ev = ctx.evidence("ct", "certificate", cert["cn"], {"query": d, **cert})
            for san in cert["san"]:
                n = _clean(san)
                if n:
                    c = new_candidate(cands, n, "ct", ev)
                    if not any(x.get("evidence_id") == ev for x in c["certs"]):
                        c["certs"].append({**cert, "evidence_id": ev})
    for kw in org_keywords(gate.org, gate.domains):
        for cert in tr.ct_keyword(kw):
            ev = ctx.evidence("ct", "certificate_keyword", cert["cn"], {"keyword": kw, **cert})
            for san in cert["san"]:
                n = _clean(san)
                if n:
                    c = new_candidate(cands, n, "ct_keyword", ev)
                    if not any(x.get("evidence_id") == ev for x in c["certs"]):
                        c["certs"].append({**cert, "evidence_id": ev})

    for d in gate.domains:  # historical hostnames
        for h in tr.wayback_hosts(d):
            n = _clean(h)
            if n:
                new_candidate(cands, n, "wayback", ctx.evidence("wayback", "historical_host", n, {"domain": d}))

    resolve(ctx, cands)
    return cands
