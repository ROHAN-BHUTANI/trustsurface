"""Scan context: ties a scan row, scope gate, transport and the evidence ledger together."""
import json
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.orm import Session

from .config import ROOT
from .models import Evidence
from .scope import ScopeGate, ScopeViolation


@dataclass
class ScanContext:
    session: Session
    scan_id: int
    gate: ScopeGate
    transport: object
    business_services: dict = field(default_factory=dict)
    cache: dict = field(default_factory=dict)  # per-scan scratch: raw http results etc.

    def evidence(self, source: str, kind: str, subject: str, raw: dict) -> int:
        e = Evidence(scan_id=self.scan_id, source=source, kind=kind, subject=subject, raw=raw)
        self.session.add(e)
        self.session.flush()
        return e.id

    # Gated network helpers: every outbound contact to a target goes through here.
    def http(self, host: str, path: str = "/", method: str = "GET", body: str | None = None, probe: bool = False):
        try:
            if probe:
                self.gate.require_probe(host, f"{method} {path}")
            else:
                self.gate.require(host, f"{method} {path}")
        except ScopeViolation as e:
            self.evidence("scope_gate", "refused", host, {"action": f"{method} {path}", "reason": str(e)})
            return None
        key = (host, path, method, body)
        if key not in self.cache:
            self.cache[key] = self.transport.http(host, path, method, body)
        return self.cache[key]

    def tls(self, host: str):
        try:
            self.gate.require(host, "tls")
        except ScopeViolation as e:
            self.evidence("scope_gate", "refused", host, {"action": "tls", "reason": str(e)})
            return None
        return self.transport.tls(host)


def load_business_services() -> dict:
    p = ROOT / "scope" / "business_services.json"
    return json.loads(Path(p).read_text(encoding="utf-8")) if p.exists() else {}
