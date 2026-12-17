"""F2 asset attribution: P(asset belongs to the organisation) from independent evidence.

Method: naive-Bayes style log-odds. Each signal adds a weight (positive supports ownership, negative
contradicts it). The weights are hand-set priors, NOT fitted to data; the evaluation harness reports
how well the resulting probabilities separate lab decoys from true assets (Brier score, errors).
"""
import math
import re

from ..collectors.discovery import apex_of, org_keywords

PRIOR = -2.0
THRESHOLD_OWN = 0.6
THRESHOLD_POSSIBLE = 0.35


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def attribute(cands: dict, org_name: str, seed_domains: list) -> None:
    """Mutates each candidate dict: adds 'attribution' (0-1) and 'attribution_reasons'."""
    org_n = _norm(org_name)
    kws = org_keywords(org_name, seed_domains)
    seeds = set(seed_domains)
    seed_names = {n for n in cands if apex_of(n) in seeds}
    org_ip_orgs = set()
    for n in seed_names:                       # learn which IP-space owner the org's own hosts sit in
        r = cands[n].get("rdap_ip")
        if r and _norm(r.get("org")) == org_n:
            org_ip_orgs.add(_norm(r["org"]))

    for name, c in cands.items():
        score, reasons = PRIOR, []

        def add(w, text, ev=None):
            nonlocal score
            score += w
            reasons.append({"weight": w, "text": text, "evidence_id": ev})

        if apex_of(name) in seeds:
            add(3.5, f"name is under the declared organisation domain {apex_of(name)}")
        rd = c.get("rdap_domain")
        if rd:
            reg = _norm(rd.get("registrant"))
            if reg and reg == org_n:
                add(3.0, f"RDAP registrant of {rd['domain']} is {rd['registrant']}")
            elif reg and "redacted" not in reg and "privacy" not in reg:
                add(-3.0, f"RDAP registrant of {rd['domain']} is a different organisation ({rd['registrant']})")
            elif reg:
                add(-0.5, f"RDAP registrant of {rd['domain']} is redacted, ownership cannot be confirmed")
        for cert in c["certs"]:
            if _norm(cert.get("org")) == org_n and org_n:
                add(2.5, f"certificate for this name was issued to {cert['org']}", cert.get("evidence_id"))
                break
        else:
            shared = [x for x in c["certs"] if any(apex_of(s) in seeds for s in x["san"] if s != name)]
            if shared:
                add(2.0, "certificate also covers names under the organisation domain", shared[0].get("evidence_id"))
        ri = c.get("rdap_ip")
        if ri:
            if _norm(ri.get("org")) in org_ip_orgs:
                add(2.0, f"IP address sits in address space owned by {ri['org']}")
            elif ri.get("org"):
                add(-1.0, f"IP address sits in address space of another organisation ({ri['org']})")
        if apex_of(name) not in seeds and any(k in name.replace(".", "-") for k in kws):
            add(0.8, "name contains the organisation keyword but is outside the organisation domains (lookalike signal)")
        if "wayback" in c["sources"] and apex_of(name) in seeds:
            add(0.5, "seen in web archive history under an organisation domain")

        p = 1 / (1 + math.exp(-score))
        c["attribution"] = round(p, 3)
        c["attribution_reasons"] = reasons
        c["owned"] = p >= THRESHOLD_OWN
