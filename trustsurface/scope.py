"""HMAC-signed scope allow-list. Every outbound request must pass the gate.

Default posture: nothing is allowed unless the signed scope names it.
Probing (OpenAPI/WSDL/GraphQL/manifest fetches) is a separate flag, off unless set per scope.
"""
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from pathlib import Path

from .config import SCOPE_KEY


class ScopeViolation(Exception):
    pass


def _canonical(d: dict) -> bytes:
    body = {k: v for k, v in d.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign_scope(d: dict, key: str = SCOPE_KEY) -> dict:
    out = dict(d)
    out["signature"] = hmac.new(key.encode(), _canonical(d), hashlib.sha256).hexdigest()
    return out


def verify_scope(d: dict, key: str = SCOPE_KEY) -> bool:
    sig = d.get("signature", "")
    expected = hmac.new(key.encode(), _canonical(d), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


@dataclass
class ScopeGate:
    org: str
    domains: list
    allow_probe: bool = False
    mode: str = "lab"
    declared: list = field(default_factory=list)
    issued: str = ""
    refusals: list = field(default_factory=list)

    def host_allowed(self, host: str) -> bool:
        h = host.lower().rstrip(".")
        return any(h == d or h.endswith("." + d) for d in self.domains)

    def require(self, host: str, action: str = "http") -> None:
        if not self.host_allowed(host):
            self.refusals.append({"host": host, "action": action, "reason": "not in signed scope"})
            raise ScopeViolation(f"{host} is outside the signed scope ({action})")

    def require_probe(self, host: str, action: str) -> None:
        self.require(host, action)
        if not self.allow_probe:
            self.refusals.append({"host": host, "action": action, "reason": "probing not enabled for this scope"})
            raise ScopeViolation(f"probing disabled for scope: {action} on {host}")


def load_scope(path: Path, key: str = SCOPE_KEY) -> ScopeGate:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if not verify_scope(d, key):
        raise ScopeViolation(f"scope file {path} failed signature verification; refusing to run")
    return ScopeGate(org=d["org"], domains=[x.lower() for x in d["domains"]],
                     allow_probe=bool(d.get("allow_probe", False)), mode=d.get("mode", "lab"),
                     declared=[x.lower() for x in d.get("declared_inventory", [])], issued=d.get("issued", ""))
