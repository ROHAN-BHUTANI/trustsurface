"""REST API + static dashboard. Run:  uvicorn trustsurface.api:app --port 8000"""
import json
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

from . import config, feeds
from .analysis.graph import build_graph
from .analysis.risk import band
from .models import (ApiEndpoint, Asset, Change, Evidence, Finding, Scan, SessionLocal, Technology, ThirdParty, init_db)
from .monitor import monitor
from .scope import load_scope, verify_scope

app = FastAPI(title="TrustSurface", version="1.0.0")
_scan_lock = threading.Lock()
WEB_DIST = config.ROOT / "web" / "dist"


def ser(o):
    return {c.name: getattr(o, c.name) for c in o.__table__.columns}


def latest(s):
    sc = s.scalars(select(Scan).where(Scan.status == "complete").order_by(Scan.id.desc())).first()
    if not sc:
        raise HTTPException(404, "no completed scan yet; POST /api/scan")
    return sc


@app.on_event("startup")
def _startup():
    init_db()


@app.get("/api/health")
def health():
    return {"ok": True, "version": app.version}


@app.get("/api/scope")
def scope():
    d = json.loads(Path(config.SCOPE_PATH).read_text(encoding="utf-8"))
    g = load_scope(config.SCOPE_PATH)
    return {"org": g.org, "mode": g.mode, "domains": g.domains, "allow_probe": g.allow_probe, "signature_valid": verify_scope(d),
            "declared_inventory": g.declared, "note": d.get("note")}


@app.get("/api/scans")
def scans():
    with SessionLocal() as s:
        return [{**ser(x), "started_at": str(x.started_at), "finished_at": str(x.finished_at)} for x in s.scalars(select(Scan).order_by(Scan.id.desc()).limit(30))]


@app.post("/api/scan")
def run_scan_endpoint():
    from .pipeline import run_scan
    if not _scan_lock.acquire(blocking=False):
        raise HTTPException(409, "a scan is already running")
    try:
        sid = run_scan()
    finally:
        _scan_lock.release()
    with SessionLocal() as s:
        sc = s.get(Scan, sid)
        n = s.scalar(select(func.count()).select_from(Change).where(Change.scan_id == sid))
        return {"scan_id": sid, "summary": sc.summary, "changes": n}


@app.post("/api/lab/{action}")
def lab_action(action: str):
    if action not in ("apply", "reset"):
        raise HTTPException(400, "action must be apply or reset")
    from lab import mutate
    return {"result": getattr(mutate, action)()}


@app.post("/api/monitor/{action}")
def monitor_action(action: str, interval: int = 30):
    if action == "start":
        monitor.start(max(5, interval))
    elif action == "stop":
        monitor.stop()
    return monitor.status()


@app.get("/api/monitor")
def monitor_status():
    return monitor.status()


@app.get("/api/overview")
def overview():
    with SessionLocal() as s:
        sc = latest(s)
        assets = list(s.scalars(select(Asset).where(Asset.scan_id == sc.id)))
        owned = [a for a in assets if a.owned and a.kind == "host"]
        finds = list(s.scalars(select(Finding).where(Finding.scan_id == sc.id)))
        reported = [f for f in finds if f.status in ("confirmed", "likely")]
        cves = [f for f in finds if f.source != "exposure"]
        tps = list(s.scalars(select(ThirdParty).where(ThirdParty.scan_id == sc.id).order_by(ThirdParty.risk.desc())))
        changes = list(s.scalars(select(Change).where(Change.scan_id == sc.id).order_by(Change.id)))
        apis = list(s.scalars(select(ApiEndpoint).where(ApiEndpoint.scan_id == sc.id)))
        bands = {b: sum(1 for f in reported if band(f.risk) == b) for b in ("critical", "high", "medium", "low")}
        top_assets = sorted(owned, key=lambda a: -a.risk)[:6]
        top_find = sorted(reported, key=lambda f: -f.risk)[:6]
        prev_id = changes[0].prev_scan_id if changes else None
        shadow = [a for a in owned if a.shadow]
        return {
            "scan": {"id": sc.id, "mode": sc.mode, "finished_at": str(sc.finished_at), "summary": sc.summary, "previous_scan": prev_id},
            "feeds": feeds.load()["meta"] | {"kev_version": feeds.load()["kev_version"]},
            "questions": {
                "exposes": {"headline": f"{len(owned)} internet-facing assets ({len(shadow)} shadow), {len(apis)} APIs",
                            "assets": len(owned), "shadow": len(shadow), "apis": len(apis),
                            "nonprod_exposed": sum(1 for a in owned if a.env not in ("production", "unknown"))},
                "depends_on": {"headline": f"{len(tps)} third parties; {sum(1 for t in tps if band(t.risk) in ('critical', 'high'))} high-risk",
                               "third_parties": len(tps), "top": [{"name": t.name, "risk": t.risk, "band": band(t.risk)} for t in tps[:3]]},
                "vulnerable": {"headline": f"{len(reported)} reported findings; {sum(1 for f in reported if f.kev)} in CISA KEV; "
                                           f"{sum(1 for f in cves if f.status == 'rejected')} candidates rejected by evidence, "
                                           f"{sum(1 for f in cves if f.status == 'uncertain')} need verification",
                               "bands": bands, "kev": sum(1 for f in reported if f.kev),
                               "rejected": sum(1 for f in cves if f.status == "rejected"), "uncertain": sum(1 for f in cves if f.status == "uncertain")},
                "changed": {"headline": f"{len(changes)} changes since scan {prev_id}" if prev_id else "baseline scan (nothing to compare yet)",
                            "count": len(changes), "by_kind": {k: sum(1 for c in changes if c.kind == k) for k in {c.kind for c in changes}}},
                "greatest_risk": {"headline": (f"{top_assets[0].name} (risk {top_assets[0].risk}); top third party {tps[0].name} ({tps[0].risk})" if top_assets and tps else "n/a"),
                                  "assets": [{"name": a.name, "risk": a.risk, "band": band(a.risk), "why": a.risk_explanation} for a in top_assets],
                                  "findings": [{"asset": f.asset, "cve": f.cve, "risk": f.risk, "band": band(f.risk), "why": f.risk_explanation} for f in top_find]},
            },
        }


@app.get("/api/assets")
def assets(owned: bool | None = None, shadow: bool | None = None):
    with SessionLocal() as s:
        sc = latest(s)
        q = select(Asset).where(Asset.scan_id == sc.id)
        if owned is not None:
            q = q.where(Asset.owned.is_(owned))
        if shadow is not None:
            q = q.where(Asset.shadow.is_(shadow))
        return [{**ser(a), "band": band(a.risk)} for a in s.scalars(q.order_by(Asset.risk.desc(), Asset.name))]


@app.get("/api/assets/{name}")
def asset_detail(name: str):
    with SessionLocal() as s:
        sc = latest(s)
        a = s.scalars(select(Asset).where(Asset.scan_id == sc.id, Asset.name == name)).first()
        if not a:
            raise HTTPException(404, "asset not found")
        techs = [ser(t) for t in s.scalars(select(Technology).where(Technology.scan_id == sc.id, Technology.asset == name))]
        finds = [{**ser(f), "band": band(f.risk)} for f in s.scalars(select(Finding).where(Finding.scan_id == sc.id, Finding.asset == name).order_by(Finding.risk.desc()))]
        apis = [ser(x) for x in s.scalars(select(ApiEndpoint).where(ApiEndpoint.scan_id == sc.id, ApiEndpoint.asset == name))]
        tps = [{"name": t.name, "category": t.category, "risk": t.risk} for t in s.scalars(select(ThirdParty).where(ThirdParty.scan_id == sc.id)) if any(u["asset"] == name for u in t.used_by)]
        return {"asset": {**ser(a), "band": band(a.risk)}, "technologies": techs, "findings": finds, "apis": apis, "third_parties": tps}


@app.get("/api/apis")
def apis():
    with SessionLocal() as s:
        return [ser(x) for x in s.scalars(select(ApiEndpoint).where(ApiEndpoint.scan_id == latest(s).id))]


@app.get("/api/technologies")
def technologies():
    with SessionLocal() as s:
        return [ser(x) for x in s.scalars(select(Technology).where(Technology.scan_id == latest(s).id).order_by(Technology.asset))]


@app.get("/api/infrastructure")
def infrastructure():
    with SessionLocal() as s:
        sc = latest(s)
        return [{"name": a.name, "ip": a.ip, "asn": a.asn, "resolves": a.resolves, "historical": a.historical, "tls": a.tls,
                 "cname": a.infra.get("cname"), "cdn_waf": a.infra.get("cdn_waf"), "ports": a.infra.get("ports"),
                 "certificate": a.infra.get("certificate"), "hsts": a.infra.get("strict_transport_security"),
                 "csp": a.infra.get("content_security_policy")}
                for a in s.scalars(select(Asset).where(Asset.scan_id == sc.id, Asset.owned.is_(True), Asset.kind == "host").order_by(Asset.name))]


@app.get("/api/vulnerabilities")
def vulnerabilities(status: str | None = None, source: str | None = None):
    with SessionLocal() as s:
        sc = latest(s)
        q = select(Finding).where(Finding.scan_id == sc.id)
        if status:
            q = q.where(Finding.status.in_(status.split(",")))
        if source:
            q = q.where(Finding.source == source)
        return [{**ser(f), "band": band(f.risk)} for f in s.scalars(q.order_by(Finding.risk.desc()))]


@app.get("/api/ledger")
def ledger_status():
    from .ledger import verify
    with SessionLocal() as s:
        return verify(s)


@app.get("/api/plan")
def plan():
    from .analysis.plan import build_plan
    with SessionLocal() as s:
        sc = latest(s)
        return build_plan([ser(f) for f in s.scalars(select(Finding).where(Finding.scan_id == sc.id))])


@app.get("/api/thirdparties")
def thirdparties():
    with SessionLocal() as s:
        return [{**ser(t), "band": band(t.risk)} for t in s.scalars(select(ThirdParty).where(ThirdParty.scan_id == latest(s).id).order_by(ThirdParty.risk.desc()))]


@app.get("/api/shadow")
def shadow():
    with SessionLocal() as s:
        sc = latest(s)
        rows = list(s.scalars(select(Asset).where(Asset.scan_id == sc.id)))
        return {"shadow": [{**ser(a), "band": band(a.risk)} for a in rows if a.shadow],
                "historical": [ser(a) for a in rows if a.historical and a.owned],
                "rejected_lookalikes": [ser(a) for a in rows if not a.owned and a.kind == "host"]}


@app.get("/api/changes")
def changes(limit: int = 200):
    with SessionLocal() as s:
        return [{**ser(c), "detected_at": str(c.detected_at)} for c in s.scalars(select(Change).order_by(Change.id.desc()).limit(limit))]


@app.get("/api/graph")
def graph(include_rejected: bool = False):
    with SessionLocal() as s:
        sc = latest(s)
        return build_graph(s, sc.id, load_scope(config.SCOPE_PATH).org, include_rejected)


@app.get("/api/evidence/{eid}")
def evidence(eid: int):
    with SessionLocal() as s:
        e = s.get(Evidence, eid)
        if not e:
            raise HTTPException(404, "evidence not found")
        return {**ser(e), "observed_at": str(e.observed_at)}


@app.get("/api/metrics")
def metrics():
    p = config.ROOT / "eval" / "results.json"
    if not p.exists():
        raise HTTPException(404, "run `python eval/run_eval.py` first")
    return json.loads(p.read_text(encoding="utf-8"))


if WEB_DIST.exists():
    app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

    @app.get("/{path:path}")
    def spa(path: str):
        f = WEB_DIST / path
        return FileResponse(f if path and f.is_file() else WEB_DIST / "index.html")
