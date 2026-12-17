"""Integration: full scan of the fictional lab, evidence integrity, scope refusal, monitoring diff."""
import os
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from lab import mutate  # noqa: E402
from trustsurface import models  # noqa: E402
from trustsurface.ai.judge import Judge  # noqa: E402


@pytest.fixture(scope="module")
def lab():
    from http.server import ThreadingHTTPServer
    from lab.server import Handler
    from trustsurface.config import LAB_PORT
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", LAB_PORT), Handler)
    except OSError:
        yield  # already running (dev lab server)
        return
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield
    srv.shutdown()


def _scan():
    from trustsurface.models import SessionLocal
    from trustsurface.pipeline import run_scan
    return run_scan(judge=Judge("replay")), SessionLocal


def test_scan_evidence_and_attribution(lab):
    mutate.reset()
    sid, SessionLocal = _scan()
    with SessionLocal() as s:
        owned = {a.name for a in s.scalars(select(models.Asset).where(models.Asset.scan_id == sid, models.Asset.owned == True))}  # noqa: E712
        assert "netbanking.lab-bank.example" in owned
        assert "lab-bank-login.example" not in owned          # decoy must not be attributed
        reported = list(s.scalars(select(models.Finding).where(models.Finding.scan_id == sid, models.Finding.status.in_(["confirmed", "likely"]))))
        assert reported
        assert all(f.evidence_ids for f in reported)            # no evidence, no finding


def test_monitoring_detects_planted_change(lab):
    from trustsurface.models import SessionLocal
    mutate.reset()
    _scan()
    mutate.apply()
    try:
        sid, _ = _scan()
        with SessionLocal() as s:
            kinds = {(c.kind, c.subject) for c in s.scalars(select(models.Change).where(models.Change.scan_id == sid))}
        assert ("new_asset", "promo.lab-bank.example") in kinds
        assert any(k == "version_change" for k, _ in kinds)
    finally:
        mutate.reset()


def test_ledger_chain_detects_tampering(lab):
    from trustsurface.ledger import verify
    from trustsurface.models import SessionLocal
    mutate.reset()
    _scan()
    with SessionLocal() as s:
        assert verify(s)["ok"]
        e = s.scalars(select(models.Evidence).order_by(models.Evidence.id.desc())).first()
        original = dict(e.raw)
        e.raw = {**original, "tampered": True}
        s.flush()
        bad = verify(s)
        assert not bad["ok"] and bad["first_bad_id"] == e.id
        s.rollback()
