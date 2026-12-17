"""Unit tests: scope gate, leakage guard, version ranges, judge contract."""
import re
from pathlib import Path

import pytest

from trustsurface.ai.judge import validate
from trustsurface.analysis.cvemap import in_range
from trustsurface.scope import ScopeGate, ScopeViolation, sign_scope, verify_scope

ROOT = Path(__file__).resolve().parent.parent


def test_scope_signature_detects_tampering():
    s = sign_scope({"org": "x", "domains": ["a.example"]})
    assert verify_scope(s)
    s["domains"].append("evil.example")
    assert not verify_scope(s)


def test_scope_gate_refuses_and_logs():
    g = ScopeGate(org="x", domains=["a.example"])
    assert g.host_allowed("www.a.example") and not g.host_allowed("a.example.evil.com")
    with pytest.raises(ScopeViolation):
        g.require("b.example")
    assert g.refusals and g.refusals[0]["host"] == "b.example"
    with pytest.raises(ScopeViolation):
        g.require_probe("www.a.example", "openapi")  # probing off by default


def test_no_ground_truth_in_product_code():
    offenders = [str(p) for p in (ROOT / "trustsurface").rglob("*.py") if re.search(r"ground_truth", p.read_text(encoding="utf-8"))]
    assert offenders == []


@pytest.mark.parametrize("ver,rng,expected", [
    ("2.4.49", {"start_incl": "2.4.49", "end_incl": "2.4.49"}, True),
    ("2.4.51", {"start_incl": "2.4.49", "end_excl": "2.4.51"}, False),
    ("1.18.0", {"end_excl": "1.21.0"}, True),
    ("1.18.0", {"start_incl": "r22", "end_incl": "r32"}, False),   # nginx Plus scheme is skipped
    ("1.12.4", {"end_excl": "3.5.0"}, True),
    ("1.12.4", {}, False),
])
def test_in_range(ver, rng, expected):
    assert in_range(ver, rng) is expected


def test_judge_downgrades_uncited_verdict():
    out = validate({"verdict": "applicable", "confidence": 0.9, "cited_evidence": []}, 3)
    assert out["verdict"] == "uncertain" and out["downgraded"]


def test_judge_rejects_citations_not_in_prompt():
    out = validate({"verdict": "applicable", "confidence": 0.9, "cited_evidence": [9]}, 3)
    assert out["verdict"] == "uncertain"


def test_judge_accepts_E_prefixed_citations():
    out = validate({"verdict": "not_applicable", "confidence": 0.8, "cited_evidence": ["E1", "e2"]}, 3)
    assert out["verdict"] == "not_applicable" and out["cited"] == [1, 2]


def test_judge_invalid_output_is_uncertain():
    assert validate("garbage", 3)["verdict"] == "uncertain"


def test_plan_greedy_picks_largest_removal_and_is_monotone():
    from trustsurface.analysis.plan import build_plan, total_points
    mk = lambda a, p, r, cve: {"asset": a, "source": "cve", "product": p, "version": "1", "cve": cve, "risk": r, "status": "likely", "kev": False, "title": ""}
    fs = [mk("a", "apache", 80, "C1"), mk("a", "apache", 60, "C2"), mk("b", "nginx", 10, "C3")]
    plan = build_plan(fs)
    assert plan["steps"][0]["asset"] == "a" and set(plan["steps"][0]["resolves"]) == {"C1", "C2"}
    cum = [s["cumulative_removed"] for s in plan["steps"]]
    assert cum == sorted(cum) and abs(cum[-1] - total_points(fs)) < 0.2
    assert plan["steps"][-1]["residual_points"] < 0.2


def _cand(name, **kw):
    base = {"name": name, "sources": ["ct"], "ev": [], "certs": [], "dns": {}, "ips": [], "cname": [], "rdap_domain": None, "rdap_ip": None, "historical": False}
    base.update(kw)
    return base


def test_unresolved_certificate_name_is_not_an_asset():
    from trustsurface.analysis.attribution import attribute
    c = {"lab.example": _cand("lab.example", ips=["198.51.100.1"], sources=["scope_seed"]), "staging.lab.example": _cand("staging.lab.example")}
    attribute(c, "Lab Co", ["lab.example"])
    assert c["lab.example"]["owned"] and not c["staging.lab.example"]["owned"]


def test_copied_registrant_name_needs_corroboration():
    from trustsurface.analysis.attribution import attribute
    seed = _cand("lab.example", ips=["198.51.100.1"], sources=["scope_seed"],
                 rdap_domain={"domain": "lab.example", "registrant": "Lab Co", "nameservers": ["ns1.lab.example"]},
                 rdap_ip={"org": "Lab Co"})
    fake = _cand("lab-co-pay.example", ips=["203.0.113.9"], rdap_domain={"domain": "lab-co-pay.example", "registrant": "Lab Co", "nameservers": ["ns.evil.example"]},
                 rdap_ip={"org": "Somewhere Else"})
    real = _cand("lab-co-pay2.example", ips=["198.51.100.9"], rdap_domain={"domain": "lab-co-pay2.example", "registrant": "REDACTED FOR PRIVACY", "nameservers": ["ns1.lab.example"]},
                 rdap_ip={"org": "Lab Co"})
    c = {"lab.example": seed, "lab-co-pay.example": fake, "lab-co-pay2.example": real}
    attribute(c, "Lab Co", ["lab.example"])
    assert not fake["owned"] and real["owned"]
