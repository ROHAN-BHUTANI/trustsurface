"""Freeze a real run into JSON for the one-click static demo (docs/).

Runs: reset lab -> scan (baseline) -> apply change -> scan -> dump every dashboard endpoint -> reset lab -> scan.
Needs the lab server on 127.0.0.1:18080. Then:  cd web && set VITE_STATIC=true && npm run build:demo
"""
import json
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from trustsurface.api import app  # noqa: E402
from trustsurface.models import Evidence, SessionLocal  # noqa: E402

OUT = ROOT / "web" / "public" / "demo-data"
OUT.mkdir(parents=True, exist_ok=True)
for f in OUT.glob("*.json"):
    f.unlink()

c = TestClient(app)
for step in ("/api/lab/reset", "/api/scan", "/api/lab/apply", "/api/scan"):
    r = c.post(step)
    assert r.status_code == 200, (step, r.text)

evidence_ids = set()


def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if "evidence" in k:
                for x in (v if isinstance(v, list) else [v]):
                    if isinstance(x, int):
                        evidence_ids.add(x)
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)


def dump(path, key=None):
    r = c.get("/api" + path)
    assert r.status_code == 200, (path, r.text)
    data = r.json()
    walk(data)
    name = key or path.strip("/").replace("/", "__")
    (OUT / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
    return data


for p in ("/overview", "/apis", "/technologies", "/infrastructure", "/vulnerabilities", "/thirdparties", "/shadow", "/changes",
          "/plan", "/ledger", "/metrics", "/scope", "/scans"):
    dump(p)
dump("/graph")
dump("/graph?include_rejected=true", "graph__rej")
for a in dump("/assets"):
    dump("/assets/" + quote(a["name"]), "assets__" + a["name"])

with SessionLocal() as s:
    ev = {}
    for e in s.scalars(select(Evidence).where(Evidence.id.in_(evidence_ids))):
        ev[str(e.id)] = {"id": e.id, "source": e.source, "kind": e.kind, "subject": e.subject, "observed_at": str(e.observed_at),
                         "raw": e.raw, "hash": e.hash, "prev_hash": e.prev_hash}
(OUT / "evidence_all.json").write_text(json.dumps(ev), encoding="utf-8")
print("exported", len(list(OUT.glob("*.json"))), "files;", len(ev), "evidence rows")

for step in ("/api/lab/reset", "/api/scan"):
    c.post(step)
