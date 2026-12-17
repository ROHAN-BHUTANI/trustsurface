"""Print a human-readable summary of the latest scan (debugging aid and README demo)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sqlalchemy import select  # noqa: E402

from trustsurface.models import (ApiEndpoint, Asset, Change, Finding, Scan, SessionLocal, Technology, ThirdParty)  # noqa: E402

s = SessionLocal()
sc = s.scalars(select(Scan).order_by(Scan.id.desc())).first()
print("SCAN", sc.id, sc.status, sc.summary)
print("\nASSETS (owned=Y / candidate)")
for a in s.scalars(select(Asset).where(Asset.scan_id == sc.id).order_by(Asset.owned.desc(), Asset.name)):
    print(f" {'Y' if a.owned else '-'} {a.name:34} attr={a.attribution:.2f} env={a.env:11}({a.env_confidence:.2f}) shadow={a.shadow!s:5} hist={a.historical!s:5} "
          f"crit={a.criticality} risk={a.risk} svc={a.services}")
print("\nTECH")
for t in s.scalars(select(Technology).where(Technology.scan_id == sc.id)):
    print(f"  {t.asset:34} {t.product:13} {t.version or '-':9} conf={t.confidence}")
print("\nAPIS")
for a in s.scalars(select(ApiEndpoint).where(ApiEndpoint.scan_id == sc.id)):
    print(f"  {a.asset:34} {a.kind:8} v={a.version} auth={a.auth}")
print("\nFINDINGS")
for f in s.scalars(select(Finding).where(Finding.scan_id == sc.id, Finding.source != "exposure").order_by(Finding.asset, Finding.cve)):
    print(f"  {f.asset:34} {f.cve:16} {f.status:9} conf={f.confidence:<5} rules={f.rules_status:14} risk={f.risk:<6} kev={f.kev!s:5} epss={f.epss}")
print("\nEXPOSURE")
for f in s.scalars(select(Finding).where(Finding.scan_id == sc.id, Finding.source == "exposure").order_by(Finding.asset)):
    print(f"  {f.asset:34} {f.cve:28} risk={f.risk}")
print("\nTHIRD PARTIES")
for t in s.scalars(select(ThirdParty).where(ThirdParty.scan_id == sc.id).order_by(ThirdParty.risk.desc())):
    print(f"  {t.name:28} {t.category:12} risk={t.risk:<6} blast={t.blast_radius} used_by={[u['asset'] for u in t.used_by]} signals={[x['signal'] for x in t.signals]}")
print("\nCHANGES")
for c in s.scalars(select(Change).where(Change.scan_id == sc.id)):
    print(f"  {c.severity:6} {c.kind:20} {c.subject}")
