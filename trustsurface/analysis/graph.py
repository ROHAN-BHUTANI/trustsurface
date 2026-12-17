"""F11 digital attack surface graph: organisation, assets, technologies, vulnerabilities, third parties,
APIs and business services, with attack paths (third party -> asset -> business service)."""
from sqlalchemy import select

from ..models import ApiEndpoint, Asset, Finding, Technology, ThirdParty
from .risk import band


def build_graph(s, scan_id: int, org: str, include_rejected: bool = False):
    nodes, edges = {}, []

    def node(id_, label, type_, **kw):
        nodes.setdefault(id_, {"id": id_, "label": label, "type": type_, **kw})

    def edge(a, b, kind, **kw):
        edges.append({"source": a, "target": b, "kind": kind, **kw})

    org_id = f"org:{org}"
    node(org_id, org, "org")
    assets = list(s.scalars(select(Asset).where(Asset.scan_id == scan_id)))
    for a in assets:
        if not a.owned and not include_rejected:
            continue
        if a.kind == "domain":
            continue
        node(f"asset:{a.name}", a.name, "asset" if a.owned else "decoy", risk=a.risk, band=band(a.risk), env=a.env, shadow=a.shadow,
             attribution=a.attribution, historical=a.historical)
        if a.owned:
            edge(org_id, f"asset:{a.name}", "owns", shadow=a.shadow)
        for sv in a.services:
            node(f"svc:{sv}", sv, "service")
            edge(f"asset:{a.name}", f"svc:{sv}", "supports")
    for t in s.scalars(select(Technology).where(Technology.scan_id == scan_id)):
        node(f"tech:{t.asset}:{t.product}", f"{t.product} {t.version or ''}".strip(), "technology", confidence=t.confidence)
        edge(f"asset:{t.asset}", f"tech:{t.asset}:{t.product}", "runs")
    for f in s.scalars(select(Finding).where(Finding.scan_id == scan_id, Finding.source != "exposure")):
        if f.status not in ("confirmed", "likely"):
            continue
        vid = f"vuln:{f.asset}:{f.cve}"
        node(vid, f.cve, "vulnerability", risk=f.risk, band=band(f.risk), kev=f.kev, status=f.status)
        tid = f"tech:{f.asset}:{f.product}"
        edge(tid if tid in nodes else f"asset:{f.asset}", vid, "affected_by")
    for ap in s.scalars(select(ApiEndpoint).where(ApiEndpoint.scan_id == scan_id)):
        aid = f"api:{ap.asset}:{ap.kind}"
        node(aid, f"{ap.kind.upper()} API", "api", auth=ap.auth)
        edge(f"asset:{ap.asset}", aid, "exposes")
    paths = []
    for t in s.scalars(select(ThirdParty).where(ThirdParty.scan_id == scan_id)):
        tid = f"tp:{t.name}"
        node(tid, t.name, "third_party", risk=t.risk, band=band(t.risk), category=t.category)
        for u in t.used_by:
            if f"asset:{u['asset']}" in nodes:
                edge(tid, f"asset:{u['asset']}", "supplies", via=u["kind"])
        paths += [{**p, "risk": t.risk, "band": band(t.risk)} for p in t.attack_paths]
    paths.sort(key=lambda p: -p["risk"])
    return {"nodes": list(nodes.values()), "edges": edges, "attack_paths": paths}
