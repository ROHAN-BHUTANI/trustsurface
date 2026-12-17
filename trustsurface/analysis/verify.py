"""F6 CVE mapping, stage 2: deterministic prerequisite rules.

A small hand-written knowledge base of CVEs whose applicability depends on an observable condition.
When the observation exists and contradicts the prerequisite the finding is rejected with that evidence.
This is deliberately narrow: anything not covered here goes to the evidence-bound judge.
Sources for each rule are the vendor advisories referenced by the CVE record.
"""

# cve -> (observable key, required value description, human reason)
PREREQUISITES = {
    "CVE-2019-9511": "http2", "CVE-2019-9513": "http2", "CVE-2019-9516": "http2",
    "CVE-2018-16843": "http2", "CVE-2018-16844": "http2",
}
REASONS = {"http2": "the vulnerable code path is only reachable when HTTP/2 is enabled"}


def check_prerequisites(cve_id: str, facts: dict):
    """facts: {'tls': {...} or None}. Returns (decision, reason, evidence_key) or None if no rule applies.
    decision is 'rejected' only when evidence shows the prerequisite is absent."""
    need = PREREQUISITES.get(cve_id)
    if not need:
        return None
    if need == "http2":
        tls = facts.get("tls")
        if not tls:
            return None  # cannot observe: leave to the judge
        if "h2" not in (tls.get("alpn") or []):
            return ("rejected", f"{REASONS['http2']}; TLS ALPN offered {tls.get('alpn') or 'no h2'} so HTTP/2 is not enabled", "tls")
        return ("kept", "HTTP/2 is offered (ALPN h2), prerequisite satisfied", "tls")
    return None
