"""F8 risk prioritisation.

  risk = 100 x exposure x exploitability x severity x blast_radius x confidence

exposure        1.0 for a live internet-facing asset, 0.5 for a historical name that no longer resolves
exploitability  1.0 if the CVE is in CISA KEV, else 0.1 + 0.9 * sqrt(EPSS) (0.3 if EPSS unknown)
severity        CVSS base score / 10 (0.5 when unknown)
blast_radius    noisy-OR of the criticality of the business services that sit behind the asset
                (for a third party: services behind every asset that loads it)
confidence      finding confidence x attribution probability of the asset

Bands: critical >= 50, high >= 25, medium >= 10, low < 10. Every score gets a one-line explanation.
"""
import math


def band(score: float) -> str:
    return "critical" if score >= 50 else "high" if score >= 25 else "medium" if score >= 10 else "low"


def noisy_or(values):
    p = 1.0
    for v in values:
        p *= (1 - max(0.0, min(1.0, v)))
    return 1 - p


def exploitability(kev: bool, epss):
    if kev:
        return 1.0
    return 0.1 + 0.9 * math.sqrt(epss) if epss is not None else 0.3


def finding_risk(*, kev, epss, cvss, blast, confidence, attribution, resolves=True, historical=False, severity_override=None):
    exposure = 0.5 if (historical or not resolves) else 1.0
    e = exploitability(kev, epss)
    s = severity_override if severity_override is not None else (cvss / 10 if cvss is not None else 0.5)
    c = confidence * attribution
    score = round(100 * exposure * e * s * blast * c, 1)
    parts = []
    parts.append("in CISA KEV (exploited in the wild)" if kev else (f"EPSS {epss:.3f}" if epss is not None else "no EPSS data"))
    parts.append(f"severity {s * 10:.1f}/10" if severity_override is None else f"severity {s * 10:.1f}/10 (configuration issue)")
    parts.append(f"blast radius {blast:.2f}")
    parts.append(f"confidence {c:.2f}")
    if exposure < 1:
        parts.append("exposure halved (name does not resolve)")
    return score, f"{band(score).upper()} {score}: " + ", ".join(parts)


def third_party_risk(signals, category_weight, blast):
    vendor_risk = min(1.0, sum(s["weight"] for s in signals))
    score = round(100 * vendor_risk * category_weight * blast, 1)
    why = ", ".join(s["signal"].replace("_", " ") for s in signals) or "no risk signals"
    return score, f"{band(score).upper()} {score}: vendor signals [{why}] x category weight {category_weight} x blast radius {blast:.2f}"
