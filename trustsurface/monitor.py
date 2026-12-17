"""F9 continuous monitoring: snapshot diff between consecutive scans, webhook out, and a scheduler loop."""
import json
import os
import threading
import time

import requests
from sqlalchemy import select

from .models import ApiEndpoint, Asset, Change, Finding, Scan, SessionLocal, Technology, ThirdParty, utcnow


def snapshot(s, scan_id: int) -> dict:
    assets = {a.name: a for a in s.scalars(select(Asset).where(Asset.scan_id == scan_id, Asset.owned.is_(True)))}
    techs = {(t.asset, t.product): t for t in s.scalars(select(Technology).where(Technology.scan_id == scan_id))}
    apis = {(a.asset, a.kind, a.url): a for a in s.scalars(select(ApiEndpoint).where(ApiEndpoint.scan_id == scan_id))}
    tps = {t.name: t for t in s.scalars(select(ThirdParty).where(ThirdParty.scan_id == scan_id))}
    finds = {(f.asset, f.cve): f for f in s.scalars(select(Finding).where(Finding.scan_id == scan_id))
             if f.status in ("confirmed", "likely") and f.source != "exposure"}
    return {"assets": assets, "techs": techs, "apis": apis, "tps": tps, "finds": finds}


def diff_scans(s, scan_id: int):
    prev = s.scalars(select(Scan).where(Scan.id < scan_id, Scan.status == "complete").order_by(Scan.id.desc())).first()
    if not prev:
        return []
    old, new = snapshot(s, prev.id), snapshot(s, scan_id)
    out = []

    def add(kind, subject, severity, detail):
        out.append(Change(scan_id=scan_id, prev_scan_id=prev.id, kind=kind, subject=subject, severity=severity, detail=detail))

    for n, a in new["assets"].items():
        if n not in old["assets"]:
            add("new_asset", n, "high" if a.shadow else "medium", {"shadow": a.shadow, "env": a.env, "attribution": a.attribution})
        else:
            o = old["assets"][n]
            if o.env != a.env:
                add("env_change", n, "medium", {"from": o.env, "to": a.env})
            if (o.tls or {}).get("version") != (a.tls or {}).get("version"):
                add("tls_change", n, "medium", {"from": (o.tls or {}).get("version"), "to": (a.tls or {}).get("version")})
            if (o.infra or {}).get("certificate") != (a.infra or {}).get("certificate"):
                add("certificate_change", n, "info", {"from": (o.infra or {}).get("certificate"), "to": (a.infra or {}).get("certificate")})
            if o.ip != a.ip:
                add("ip_change", n, "info", {"from": o.ip, "to": a.ip})
    for n in old["assets"]:
        if n not in new["assets"]:
            add("asset_removed", n, "info", {})
    for k, t in new["techs"].items():
        if k not in old["techs"]:
            add("new_technology", f"{k[0]}: {k[1]} {t.version or ''}".strip(), "info", {"asset": k[0], "product": k[1], "version": t.version})
        elif old["techs"][k].version != t.version:
            add("version_change", f"{k[0]}: {k[1]}", "medium", {"asset": k[0], "product": k[1], "from": old["techs"][k].version, "to": t.version})
    for k, a in new["apis"].items():
        if k not in old["apis"]:
            add("new_api", f"{k[0]} {k[1]}", "medium", {"asset": k[0], "kind": k[1], "url": k[2]})
    for n, t in new["tps"].items():
        if n not in old["tps"]:
            add("new_third_party", n, "high" if t.risk >= 25 else "medium", {"category": t.category, "risk": t.risk, "used_by": [u["asset"] for u in t.used_by]})
    for k, f in new["finds"].items():
        if k not in old["finds"]:
            add("new_vulnerability", f"{k[0]}: {k[1]}", "high" if f.risk >= 25 or f.kev else "medium",
                {"asset": k[0], "cve": k[1], "kev": f.kev, "risk": f.risk})
    for k in old["finds"]:
        if k not in new["finds"]:
            add("vulnerability_resolved", f"{k[0]}: {k[1]}", "info", {"asset": k[0], "cve": k[1]})
    for c in out:
        s.add(c)
    s.flush()
    hook = os.environ.get("TRUSTSURFACE_WEBHOOK")
    if hook and out:
        try:
            requests.post(hook, json={"scan_id": scan_id, "changes": [{"kind": c.kind, "subject": c.subject, "severity": c.severity, "detail": c.detail} for c in out]}, timeout=5)
        except requests.RequestException:
            pass
    return out


class Monitor:
    """Runs scans on a schedule in a background thread."""

    def __init__(self):
        self.thread = None
        self.stop_flag = threading.Event()
        self.interval = 0
        self.runs = 0
        self.last_error = None

    def start(self, interval: int):
        from .pipeline import run_scan
        if self.thread and self.thread.is_alive():
            return
        self.interval, self.stop_flag = interval, threading.Event()

        def loop():
            while not self.stop_flag.is_set():
                try:
                    run_scan()
                    self.runs += 1
                    self.last_error = None
                except Exception as e:  # keep the monitor alive; surface the error in /api/monitor
                    self.last_error = repr(e)
                self.stop_flag.wait(self.interval)

        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_flag.set()

    def status(self):
        return {"running": bool(self.thread and self.thread.is_alive() and not self.stop_flag.is_set()), "interval": self.interval,
                "runs": self.runs, "last_error": self.last_error}


monitor = Monitor()
