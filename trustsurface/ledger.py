"""Tamper-evident evidence ledger.

Each evidence row stores hash = SHA-256(prev_hash || canonical(scan_id, source, kind, subject, raw)), chained across scans in id
order. Editing, deleting or reordering any earlier row breaks every later hash, so a finding can be checked against the exact
observation that supports it.

Limit: a chain detects tampering by anyone who does not also rewrite every later hash. It is not a signature and not a
timestamp authority; anchoring the head hash somewhere external (a signed release, a transparency log) would close that gap.
"""
import hashlib
import json

from sqlalchemy import select

from .models import Evidence


def _digest(prev: str, e) -> str:
    body = json.dumps({"scan": e.scan_id, "source": e.source, "kind": e.kind, "subject": e.subject, "raw": e.raw},
                      sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + body).encode()).hexdigest()


def seal(session, scan_id: int) -> None:
    """Chain every not-yet-sealed row of this scan onto the end of the ledger."""
    session.flush()
    prev = session.scalar(select(Evidence.hash).where(Evidence.hash != "").order_by(Evidence.id.desc()).limit(1)) or ""
    for e in session.scalars(select(Evidence).where(Evidence.scan_id == scan_id, Evidence.hash == "").order_by(Evidence.id)):
        e.prev_hash, e.hash = prev, _digest(prev, e)
        prev = e.hash
    session.flush()


def verify(session) -> dict:
    prev, n = "", 0
    for e in session.scalars(select(Evidence).order_by(Evidence.id)):
        n += 1
        if e.prev_hash != prev or e.hash != _digest(prev, e):
            return {"ok": False, "entries": n, "first_bad_id": e.id, "head": prev}
        prev = e.hash
    return {"ok": True, "entries": n, "first_bad_id": None, "head": prev}
