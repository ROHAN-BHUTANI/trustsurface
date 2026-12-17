import os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sqlalchemy import select
from trustsurface.ai.judge import Judge
from trustsurface.models import Asset, Finding, SessionLocal
from trustsurface.pipeline import run_scan
sid = run_scan(judge=Judge(os.environ.get("J", "off")))
NEW = ["staging.lab-bank.example", "lab-bank-support.example", "labbank-rewards.example", "intranet-gw.lab-bank.example", "kiosk.lab-bank.example", "portal-test.lab-bank.example"]
with SessionLocal() as s:
    for a in s.scalars(select(Asset).where(Asset.scan_id == sid, Asset.name.in_(NEW))):
        print("ASSET", a.name, "owned" if a.owned else "NOT-owned", a.attribution, a.env, a.risk)
    for f in s.scalars(select(Finding).where(Finding.scan_id == sid, Finding.source == "cve", Finding.asset.in_(NEW))):
        print("FIND", f.asset, f.cve, f.product, f.version, f.status)
