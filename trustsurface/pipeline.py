"""Scan pipeline: discovery -> attribution -> fetch -> classify -> tech -> APIs -> CVE mapping -> third parties
-> risk -> persist -> diff. Everything stored is backed by ledger evidence rows."""
import re
from datetime import date, datetime, timezone

from . import config
from .ai.judge import Judge
from .analysis import apis as apis_mod
from .analysis import cvemap, risk, tech as tech_mod, thirdparty
from .analysis.attribution import THRESHOLD_OWN, attribute
from .analysis.classify import classify
from .analysis.verify import check_prerequisites
from .collectors.discovery import _clean, apex_of, discover, new_candidate, resolve
from .context import ScanContext, load_business_services
from .models import (ApiEndpoint, Asset, Change, Finding, Scan, SessionLocal, Technology, ThirdParty, init_db, utcnow)
from .scope import load_scope
from .transport import make_transport

SEV_LABEL = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}


def _services_for(host, services):
    names = [n for n, s in services.items() if host in s["hosts"]]
    crit = risk.noisy_or([services[n]["criticality"] for n in names]) if names else 0.1
    return names, round(crit, 3)


def _judge_evidence(asset, tech, all_techs, tls, page):
    ev = [{"text": f"{tech['how']} on {asset}"}]
    if tech["context"].get("os"):
        ev.append({"text": f"Operating system / distribution hint from the banner: {tech['context']['os']}"
                           + (" (distributions often backport security fixes without changing the upstream version string)"
                              if tech["context"].get("distro_backports") else "")})
    others = [f"{t['product']} {t['version'] or '(version unknown)'}" for t in all_techs if t is not tech]
    if others:
        ev.append({"text": "Other components detected on the same host: " + ", ".join(others)})
    if tls:
        ev.append({"text": f"TLS negotiated {tls.get('version')}, ALPN offered {tls.get('alpn')}"})
    if page and page.get("title"):
        ev.append({"text": f"Page title: {page['title']}"})
    ev.append({"text": "Only low-intrusion observations were made on port 443: no configuration files, loaded-module lists, "
                       "other listening ports or internal settings were observed."})
    return ev


def _osv_lookup(ctx, eco, name, version):
    from . import feeds
    key = f"{eco}:{name}@{version}"
    cache = feeds.load()["osv"]
    if key in cache:
        return cache[key], "cache"
    if ctx.transport.name == "live":
        import requests
        try:
            r = requests.post("https://api.osv.dev/v1/query", json={"package": {"name": name, "ecosystem": eco}, "version": version}, timeout=30)
            return [{"id": v["id"], "aliases": v.get("aliases", []), "summary": v.get("summary", ""),
                     "severity": (v.get("database_specific") or {}).get("severity")} for v in r.json().get("vulns", [])], "live"
        except Exception:
            return [], "error"
    return [], "miss"


def run_scan(mode: str | None = None, scope_path=None, judge: Judge | None = None, session=None) -> int:
    init_db()
    own = session is None
    s = session or SessionLocal()
    gate = load_scope(scope_path or config.SCOPE_PATH)
    mode = mode or gate.mode
    scan = Scan(mode=mode, status="running")
    s.add(scan)
    s.flush()
    ctx = ScanContext(session=s, scan_id=scan.id, gate=gate, transport=make_transport(mode), business_services=load_business_services())
    today = gate.issued or date.today().isoformat() if mode == "lab" else date.today().isoformat()
    judge = judge or Judge()
    services = ctx.business_services

    # --- F1/F2: discovery and attribution
    cands = discover(ctx)
    attribute(cands, gate.org, gate.domains)

    # --- fetch + analyse owned, resolving, in-scope hosts (with one expansion pass for page-discovered hosts)
    pages, techs_by_host, tls_by_host, apis_by_host, manifests_by_host, res_by_host = {}, {}, {}, {}, {}, {}
    infra_by_host, env_by_host, env_ev = {}, {}, {}
    done = set()
    for round_no in range(2):
        todo = [n for n, c in cands.items() if c["owned"] and (c["ips"] or c["cname"]) and gate.host_allowed(n) and n not in done and n not in gate.domains]
        if not todo:
            break
        for name in todo:
            done.add(name)
            res = ctx.http(name, "/")
            tls = ctx.tls(name)
            if tls:
                tls_by_host[name] = (tls, ctx.evidence("tls", "handshake", name, tls))
            if not res:
                continue
            res_by_host[name] = res
            ev = ctx.evidence("http", "response", name, {"path": "/", "status": res.status, "headers": res.headers, "body_excerpt": res.body[:1500]})
            techs, infra, page = tech_mod.detect(res, ev)
            page["has_form"] = bool(re.search(r"<form\b", res.body, re.I))
            pages[name], techs_by_host[name], infra_by_host[name] = page, techs, infra
            env_by_host[name] = classify(name, page)
            cands[name]["ev"].append(ev)
            a, m = apis_mod.discover_apis(ctx, name, res)
            apis_by_host[name], manifests_by_host[name] = a, m
            # hosts referenced by the page that belong to the organisation's domains
            if round_no == 0:
                for href in re.findall(r"""(?:href|src|action)=["']https?://([^/"':]+)""", res.body, re.I):
                    h = _clean(href)
                    if h and apex_of(h) in gate.domains and h not in cands:
                        new_candidate(cands, h, "page_link", ev)
                        resolve(ctx, cands, only={h})
                        attribute({h: cands[h]}, gate.org, gate.domains)
    for name, c in cands.items():
        if name not in env_by_host:
            env_by_host[name] = ("unknown", 0.0, []) if name in gate.domains else classify(name, None)

    # --- persist assets
    asset_rows = {}
    for name, c in sorted(cands.items()):
        names, crit = _services_for(name, services)
        env, conf, reasons = env_by_host[name]
        tls = tls_by_host.get(name, (None, None))[0]
        infra = dict(infra_by_host.get(name, {}))
        infra.update({"ips": c["ips"], "cname": c["cname"], "dns": c["dns"], "ports": [443] if name in res_by_host else [], "sources": c["sources"]})
        if tls:
            infra["certificate"] = {"issuer": tls.get("issuer"), "not_after": tls.get("not_after")}
        is_apex = name in gate.domains
        owned = c["owned"]
        a = Asset(scan_id=scan.id, name=name, kind="domain" if is_apex else "host", ip=(c["ips"] or [None])[0],
                  asn=(tls or {}).get("asn") or (c.get("rdap_ip") or {}).get("asn"), resolves=bool(c["ips"] or c["cname"]),
                  historical=c["historical"], declared=name in gate.declared, owned=owned,
                  shadow=bool(owned and not is_apex and not c["historical"] and (c["ips"] or c["cname"]) and name not in gate.declared),
                  attribution=c["attribution"], attribution_reasons=c["attribution_reasons"], env=env if owned else "unknown",
                  env_confidence=conf if owned else 0.0, env_reasons=reasons if owned else [], tls=tls or {}, infra=infra,
                  services=names, criticality=crit, evidence_ids=sorted(set(c["ev"])))
        s.add(a)
        asset_rows[name] = a
    s.flush()

    # --- technologies and APIs
    tech_rows = {}
    for host, techs in techs_by_host.items():
        for t in techs:
            row = Technology(scan_id=scan.id, asset=host, product=t["product"], category=t["category"], version=t["version"],
                             confidence=t["confidence"], context={**t["context"], "how": t["how"]}, evidence_ids=[t["evidence_id"]])
            s.add(row)
            tech_rows[(host, t["product"])] = row
    api_count = 0
    for host, items in apis_by_host.items():
        for ap in items:
            s.add(ApiEndpoint(scan_id=scan.id, asset=host, kind=ap["kind"], url=ap["url"], version=ap.get("version"), auth=ap["auth"],
                              doc_exposed=ap["doc_exposed"], risk_notes=ap["risk_notes"], evidence_ids=[ap["evidence_id"]]))
            api_count += 1

    # --- F6: CVE mapping (rules -> prerequisites -> judge)
    findings = []
    for host, techs in techs_by_host.items():
        asset = asset_rows[host]
        tls, tls_ev = tls_by_host.get(host, (None, None))
        for t in techs:
            if not t["version"] and t["product"] in cvemap.CPE and asset.owned:
                # Blind spot made visible: a vulnerable but version-hiding component must not look "clean".
                s.add(Finding(scan_id=scan.id, asset=host, source="coverage", cve="TS-VERSION-HIDDEN", product=t["product"], version=None,
                              title=f"{t['product']} detected but its version is not disclosed: CVEs cannot be assessed passively",
                              status="uncertain", confidence=0.0, risk=0.0, risk_explanation="not scored: coverage gap",
                              reasoning=["the server banner names the product but hides the version, so no version-range matching is possible",
                                         "verify the real version with the owner; do not read the absence of CVE findings here as 'safe'"],
                              evidence_ids=[t["evidence_id"]]))
            for cand in cvemap.candidates_for(t["product"], t["version"]):
                en = cvemap.enrich(cand["cve"])
                rec = cand["record"]
                rules_conf = round(t["confidence"] * 0.9, 2)
                reasoning = [f"{t['product']} {t['version']} is inside the affected range of {cand['cve']} ({t['how']})"]
                status, conf, rules_status, evidence, judge_res = "likely", rules_conf, "matched", [t["evidence_id"]], {}
                pre = check_prerequisites(cand["cve"], {"tls": tls})
                if pre:
                    evidence.append(tls_ev)
                    if pre[0] == "rejected":
                        status, conf, rules_status = "rejected", 0.9, "prereq_rejected"
                    else:
                        conf = min(0.95, conf + 0.05)
                    reasoning.append(pre[1])
                if status != "rejected":
                    rng = {k: v for k, v in cand["match"].items() if k.startswith(("start", "end", "version")) and v}
                    res = judge.judge({"asset": host, "env": asset.env, "product": t["product"], "version": t["version"],
                                       "tech_confidence": t["confidence"],
                                       "evidence": _judge_evidence(host, t, techs, tls, pages.get(host)),
                                       "cve": {"id": cand["cve"], "cvss": rec["cvss"], "kev": en["kev"], "description": rec["description"],
                                               "range": rng}})
                    if res:
                        judge_res = res
                        reasoning.append(f"AI judge ({res['model'] or res['provider']}): {res['verdict']} - {res['rationale']}")
                        if res["verdict"] == "applicable":
                            conf = round(res["confidence"], 2)
                            status = "confirmed" if conf >= 0.8 else "likely"
                        elif res["verdict"] == "not_applicable":
                            conf = round(res["confidence"], 2)
                            status = "rejected" if conf >= 0.6 else "uncertain"
                        else:
                            conf = 0.5
                            status = "likely" if en["kev"] else "uncertain"
                            if en["kev"]:
                                reasoning.append("listed in CISA KEV: kept for verification although prerequisites are unproven")
                blast = asset.criticality
                score, why = risk.finding_risk(kev=en["kev"], epss=en["epss"], cvss=rec["cvss"], blast=blast, confidence=conf,
                                               attribution=asset.attribution, resolves=asset.resolves, historical=asset.historical)
                if status in ("rejected", "uncertain"):
                    score = round(score * (0.0 if status == "rejected" else 0.5), 1)
                    why = f"{status.upper()}: " + why
                f = Finding(scan_id=scan.id, asset=host, source="cve", cve=cand["cve"], product=t["product"], version=t["version"],
                            title=rec["description"][:300], cvss=rec["cvss"], epss=en["epss"], kev=en["kev"], rules_status=rules_status,
                            status=status, confidence=conf, reasoning=reasoning, judge=judge_res, risk=score, risk_explanation=why,
                            evidence_ids=sorted(set(evidence)))
                s.add(f)
                findings.append(f)

    # --- OSV advisories for exposed manifests
    from . import feeds as feeds_mod
    for host, mans in manifests_by_host.items():
        asset = asset_rows[host]
        for man in mans:
            for pkg, spec in man["dependencies"].items():
                ver = re.sub(r"^[\^~>=<\s]+", "", str(spec))
                vulns, src = _osv_lookup(ctx, "npm", pkg, ver)
                for v in vulns:
                    cves = [a for a in v["aliases"] if a.startswith("CVE-")]
                    cid = cves[0] if cves else v["id"]
                    en = cvemap.enrich(cid) if cves else {"kev": False, "epss": None}
                    sev = SEV_LABEL.get((v.get("severity") or "").upper())
                    score, why = risk.finding_risk(kev=en["kev"], epss=en["epss"], cvss=sev, blast=asset.criticality, confidence=0.8,
                                                   attribution=asset.attribution, resolves=asset.resolves)
                    f = Finding(scan_id=scan.id, asset=host, source="osv", cve=cid, product=pkg, version=ver, title=v["summary"][:300], cvss=sev,
                                epss=en["epss"], kev=en["kev"], status="likely", confidence=0.8,
                                reasoning=[f"{pkg}@{ver} is declared in {man['path']} exposed on {host}; OSV advisory {v['id']} lists this version as affected",
                                           "whether the vulnerable code path is reachable in the running application is not verified"],
                                risk=score, risk_explanation=why, evidence_ids=[man["evidence_id"]])
                    s.add(f)
                    findings.append(f)

    # --- exposure (configuration) findings, each from a direct observation
    def exposure(host, code, title, sev, ev_ids, reason):
        asset = asset_rows[host]
        score, why = risk.finding_risk(kev=False, epss=None, cvss=None, blast=asset.criticality, confidence=0.95, attribution=asset.attribution,
                                       resolves=asset.resolves, historical=asset.historical, severity_override=sev)
        s.add(Finding(scan_id=scan.id, asset=host, source="exposure", cve=code, product="configuration", version=None, title=title, cvss=sev * 10,
                      status="confirmed", confidence=0.95, reasoning=[reason], risk=score, risk_explanation=why, evidence_ids=[e for e in ev_ids if e]))

    for host, a in asset_rows.items():
        if not a.owned or a.kind == "domain":
            continue
        tls, tls_ev = tls_by_host.get(host, (None, None))
        if tls:
            if tls.get("version") in ("TLSv1", "TLSv1.0", "TLSv1.1"):
                exposure(host, "TS-TLS-LEGACY", f"Legacy protocol {tls['version']} is accepted", 0.5, [tls_ev], f"TLS handshake negotiated {tls['version']}")
            try:
                days = (date.fromisoformat(str(tls["not_after"])[:10]) - date.fromisoformat(today)).days
                if days < 30:
                    exposure(host, "TS-CERT-EXPIRY", f"Certificate expires in {days} days", 0.4, [tls_ev], f"certificate notAfter {tls['not_after']}")
            except (ValueError, TypeError):
                pass
        if a.env in ("uat", "development", "testing", "qa", "sandbox") and a.resolves:
            exposure(host, "TS-NONPROD-EXPOSED", f"Non-production ({a.env}) environment reachable from the Internet", 0.5, a.evidence_ids[-1:], f"environment classified {a.env}")
        if a.shadow:
            exposure(host, "TS-SHADOW-ASSET", "Asset attributed to the organisation but absent from the declared inventory", 0.3, a.evidence_ids[:1], "attribution >= threshold and not in declared inventory")
        for ap in apis_by_host.get(host, []):
            if ap["kind"] == "graphql":
                exposure(host, "TS-GRAPHQL-OPEN", "GraphQL endpoint answers unauthenticated queries", 0.5, [ap["evidence_id"]], "benign __typename query succeeded")
            elif ap["doc_exposed"]:
                exposure(host, f"TS-API-DOC-EXPOSED-{ap['kind'].upper()}", f"{ap['kind'].upper()} API description is publicly retrievable", 0.3, [ap["evidence_id"]], "documentation fetched without authentication")
        for man in manifests_by_host.get(host, []):
            exposure(host, "TS-MANIFEST-EXPOSED", f"Dependency manifest {man['path']} is publicly retrievable", 0.5, [man["evidence_id"]], "package manifest fetched without authentication")
    s.flush()

    # --- F7/F8/F11 third parties and attack paths
    owned_assets = [{"name": a.name, "owned": a.owned, "criticality": a.criticality, "services": a.services} for a in asset_rows.values()]
    seen_apex = ctx.cache.setdefault("rdap_apex", {})

    def rdap_fn(ap):                            # passive RDAP lookup for third-party domains (no contact with the vendor)
        if ap not in seen_apex:
            r = ctx.transport.rdap_domain(ap)
            seen_apex[ap] = (r, ctx.evidence("rdap", "domain", ap, r or {"error": "no rdap record"}))
        return seen_apex[ap]
    rdap_by_apex = rdap_fn
    tps = thirdparty.build_third_parties(owned_assets, pages, {n: c["dns"] for n, c in cands.items()}, gate.domains, rdap_by_apex, today, ctx.evidence)
    tp_count = 0
    for key, t in tps.items():
        reach = sorted({sv for u in t["used_by"] for sv in asset_rows[u["asset"]].services})
        blast = round(risk.noisy_or([services[x]["criticality"] for x in reach]), 3) if reach else 0.1
        score, why = risk.third_party_risk(t["signals"], thirdparty.CATEGORY_WEIGHT.get(t["category"], 0.6), blast)
        paths = []
        for u in t["used_by"]:
            a = asset_rows[u["asset"]]
            for sv in (a.services or ["(no business service mapped)"]):
                how = {"script": "runs as a script inside the page", "stylesheet": "is loaded into the page", "iframe": "is embedded in the page",
                       "cname": "receives traffic through a DNS alias", "mx": "handles the organisation's email", "spf": "may send email as the organisation"}[u["kind"]]
                paths.append({"third_party": t["name"], "asset": u["asset"], "service": sv, "via": u["kind"],
                              "explanation": f"{t['name']} {how} on {u['asset']}, which supports {sv}; a compromise of {t['name']} reaches {sv}."})
        s.add(ThirdParty(scan_id=scan.id, name=t["name"], domain=t["domain"], category=t["category"], used_by=t["used_by"], signals=t["signals"],
                         blast_radius=blast, risk=score, risk_explanation=why, attack_paths=paths, evidence_ids=sorted(set(t["evidence_ids"]))))
        tp_count += 1

    # --- asset-level risk (noisy-OR of its findings that are reported)
    by_asset = {}
    for f in findings:
        by_asset.setdefault(f.asset, []).append(f)
    s.flush()
    for f in s.query(Finding).filter_by(scan_id=scan.id).all():
        by_asset.setdefault(f.asset, [])
        if f not in by_asset[f.asset]:
            by_asset[f.asset].append(f)
    for host, fl in by_asset.items():
        live = [f for f in fl if f.status in ("confirmed", "likely")]
        a = asset_rows[host]
        a.risk = round(100 * risk.noisy_or([f.risk / 100 for f in live]), 1)
        top = sorted(live, key=lambda f: -f.risk)[:2]
        a.risk_explanation = (f"{risk.band(a.risk).upper()} {a.risk}: " + "; ".join(f"{f.cve} ({f.risk})" for f in top)) if top else "no reported findings"

    from .ledger import seal
    seal(s, scan.id)
    scan.status = "complete"
    scan.finished_at = utcnow()
    scan.summary = {"assets_owned": sum(a.owned for a in asset_rows.values()), "assets_candidates": len(asset_rows),
                    "shadow": sum(a.shadow for a in asset_rows.values()), "apis": api_count, "third_parties": tp_count,
                    "findings_reported": sum(1 for f in s.query(Finding).filter_by(scan_id=scan.id).all() if f.status in ("confirmed", "likely")),
                    "scope_refusals": len(gate.refusals), "judge": judge.provider, "judge_stats": judge.stats, "today": today}
    s.flush()
    from .monitor import diff_scans
    diff_scans(s, scan.id)
    s.commit()
    sid = scan.id
    if own:
        s.close()
    return sid
