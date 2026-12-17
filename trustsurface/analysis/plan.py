"""Fix-first plan: which remediations remove the most risk?

Risk points = sum over assets of asset risk, where asset risk = 100 x noisy-OR of its reported finding risks
(the same formula the scan uses). Linear in assets on purpose: a noisy-OR across the whole organisation saturates near 100
and hides the benefit of any single fix.

An action is one remediation unit: patch one component on one asset (all its CVE/OSV findings), or fix one configuration
finding. Greedy selection: repeatedly pick the action whose removal lowers total risk points the most. Greedy is a heuristic,
not an optimum, and ignores effort; the plan says so.
"""
from .risk import noisy_or

LIVE = ("confirmed", "likely")


def _asset_risk(findings):
    return round(100 * noisy_or([f["risk"] / 100 for f in findings]), 1)


def total_points(findings):
    by = {}
    for f in findings:
        by.setdefault(f["asset"], []).append(f)
    return round(sum(_asset_risk(v) for v in by.values()), 1)


def action_key(f):
    if f["source"] in ("cve", "osv"):
        return (f["asset"], f["product"], f["version"] or "")
    return (f["asset"], f["cve"], "")


def action_label(key, f):
    asset, prod, ver = key
    if f["source"] in ("cve", "osv"):
        return f"Patch {prod} {ver}".strip() + f" on {asset}"
    return f"{f['title'] or f['cve']} on {asset}"


def build_plan(all_findings, limit=8):
    live = [f for f in all_findings if f["status"] in LIVE and f["risk"] > 0]
    start = total_points(live)
    remaining = list(live)
    steps, cum = [], 0.0
    for rank in range(1, limit + 1):
        groups = {}
        for f in remaining:
            groups.setdefault(action_key(f), []).append(f)
        best = None
        for k, fl in groups.items():
            after = [f for f in remaining if action_key(f) != k]
            gain = total_points(remaining) - total_points(after)
            if best is None or gain > best[1]:
                best = (k, gain, fl, after)
        if not best or best[1] <= 0:
            break
        k, gain, fl, after = best
        cum += gain
        steps.append({
            "rank": rank, "action": action_label(k, fl[0]), "asset": k[0],
            "resolves": [f["cve"] for f in fl], "kev": sum(1 for f in fl if f["kev"]),
            "risk_removed": round(gain, 1), "cumulative_removed": round(cum, 1),
            "cumulative_pct": round(100 * cum / start, 1) if start else 0.0,
            "residual_points": round(start - cum, 1),
        })
        remaining = after
    return {"total_points": start, "steps": steps, "method": "greedy by total risk points removed; effort not modelled"}
