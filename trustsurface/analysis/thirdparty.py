"""F7/F8 third-party and dependency discovery, plus F11 attack-path tracing.

Third parties come from observations only: script/link/iframe references in fetched pages, CNAME targets,
MX and SPF includes. External hosts are NEVER contacted (they are outside the signed scope); signals use
the page itself and RDAP data already in the ledger.
"""
import re
from urllib.parse import urlparse

from ..collectors.discovery import apex_of

# Public vendor catalogue: domain suffix -> (vendor, category). Used for naming and categorising only.
VENDORS = {
    "googletagmanager.com": ("Google Tag Manager", "analytics"), "google-analytics.com": ("Google Analytics", "analytics"),
    "fonts.googleapis.com": ("Google Fonts", "cdn"), "fonts.gstatic.com": ("Google Fonts", "cdn"),
    "code.jquery.com": ("jQuery CDN", "cdn"), "cdn.jsdelivr.net": ("jsDelivr", "cdn"), "cdnjs.cloudflare.com": ("cdnjs", "cdn"),
    "unpkg.com": ("unpkg", "cdn"), "checkout.razorpay.com": ("Razorpay", "payment"), "js.stripe.com": ("Stripe", "payment"),
    "zendesk.com": ("Zendesk", "crm_support"), "freshdesk.com": ("Freshdesk", "crm_support"), "salesforce.com": ("Salesforce", "crm_support"),
    "hotjar.com": ("Hotjar", "analytics"), "static.hotjar.com": ("Hotjar", "analytics"), "facebook.net": ("Meta Pixel", "analytics"),
    "cloudflare.com": ("Cloudflare", "cdn"), "cloudfront.net": ("Amazon CloudFront", "cdn"), "amazonaws.com": ("Amazon Web Services", "cloud"),
    "azureedge.net": ("Azure CDN", "cdn"), "workday.com": ("Workday", "hr_platform"), "greenhouse.io": ("Greenhouse", "hr_platform"),
    "google.com": ("Google", "cloud"), "googleusercontent.com": ("Google", "cloud"), "mailhost-lab.example": ("Mailhost (lab)", "email"),
}
CATEGORY_WEIGHT = {"payment": 1.0, "crm_support": 0.8, "cloud": 0.8, "email": 0.7, "hr_platform": 0.6, "analytics": 0.5, "cdn": 0.6, "unknown": 0.6}


def vendor_of(host: str):
    h = host.lower()
    for suf, v in VENDORS.items():
        if h == suf or h.endswith("." + suf):
            return v
    return (h, "unknown")


def extract_refs(html: str):
    """Return [{'url','host','kind','sri'}] for external references in a page."""
    refs = []
    for m in re.finditer(r"<script\b([^>]*)>", html, re.I):
        a = m.group(1)
        s = re.search(r"""src=["']([^"']+)["']""", a, re.I)
        if s:
            refs.append({"url": s.group(1), "kind": "script", "sri": bool(re.search(r"integrity=", a, re.I))})
    for m in re.finditer(r"<link\b([^>]*)>", html, re.I):
        a = m.group(1)
        s = re.search(r"""href=["']([^"']+)["']""", a, re.I)
        if s and re.search(r"stylesheet", a, re.I):
            refs.append({"url": s.group(1), "kind": "stylesheet", "sri": bool(re.search(r"integrity=", a, re.I))})
    for m in re.finditer(r"""<iframe\b[^>]*src=["']([^"']+)["']""", html, re.I):
        refs.append({"url": m.group(1), "kind": "iframe", "sri": False})
    out = []
    for r in refs:
        if r["url"].startswith("//"):
            r["url"] = "https:" + r["url"]
        u = urlparse(r["url"])
        if u.hostname:
            out.append({**r, "host": u.hostname.lower()})
    return out


def spf_includes(txts):
    out = []
    for t in txts:
        out += re.findall(r"include:([\w.\-]+)", t)
    return out


def build_third_parties(assets: list, pages: dict, dns: dict, seeds: list, rdap_by_apex: dict, now_iso: str, ev_fn):
    """assets: [{'name','owned','criticality','services'}]; pages: name -> page dict (html, evidence_id, has_form);
    dns: name -> records. Returns dict domain -> third party record."""
    tps: dict = {}

    def tp(domain):
        v, cat = vendor_of(domain)
        key = v if cat != "unknown" else domain
        return tps.setdefault(key, {"name": v, "domain": domain, "category": cat, "used_by": [], "signals": [], "evidence_ids": [],
                                    "domains": set()})

    seed_apex = set(seeds)
    for a in assets:
        if not a["owned"]:
            continue
        page = pages.get(a["name"])
        if page:
            for r in extract_refs(page["html"]):
                if apex_of(r["host"]) in seed_apex:
                    continue
                t = tp(r["host"])
                t["domains"].add(r["host"])
                t["used_by"].append({"asset": a["name"], "kind": r["kind"], "sri": r["sri"], "url": r["url"], "page_has_form": page.get("has_form", False)})
                t["evidence_ids"].append(page["evidence_id"])
        rec = dns.get(a["name"], {})
        for cn in rec.get("CNAME", []):
            cn = cn.rstrip(".")
            if apex_of(cn) not in seed_apex:
                t = tp(cn)
                t["domains"].add(cn)
                t["used_by"].append({"asset": a["name"], "kind": "cname", "sri": None, "url": cn, "page_has_form": False})
        if a["name"] in seeds:
            for mx in rec.get("MX", []):
                host = mx.split()[-1].rstrip(".")
                if apex_of(host) not in seed_apex:
                    t = tp(host)
                    t["used_by"].append({"asset": a["name"], "kind": "mx", "sri": None, "url": host, "page_has_form": False})
            for inc in spf_includes(rec.get("TXT", [])):
                if apex_of(inc) not in seed_apex:
                    t = tp(inc)
                    t["used_by"].append({"asset": a["name"], "kind": "spf", "sri": None, "url": inc, "page_has_form": False})

    from datetime import date
    today = date.fromisoformat(now_iso[:10])
    for key, t in tps.items():
        signals = []
        apex = apex_of(t["domain"])
        rd, rd_ev = rdap_by_apex(apex)
        t["evidence_ids"].append(rd_ev)
        scripts = [u for u in t["used_by"] if u["kind"] == "script"]
        known = t["category"] != "unknown"  # dynamic vendor scripts usually cannot use SRI, so the signal weighs less
        if scripts and not all(u["sri"] for u in scripts):
            signals.append({"signal": "no_sri", "weight": 0.1 if known else 0.25, "detail": f"{len(scripts)} script reference(s) load without Subresource Integrity, so a vendor-side change runs unchecked in the page"})
        if any(u["page_has_form"] and u["kind"] == "script" for u in t["used_by"]):
            signals.append({"signal": "on_sensitive_page", "weight": 0.15 if known else 0.25, "detail": "loaded as a script on a page that contains a login or input form"})
        if t["category"] == "unknown":
            signals.append({"signal": "unknown_vendor", "weight": 0.2, "detail": "vendor not in the known-vendor catalogue"})
        if rd and rd.get("created"):
            try:
                age = (today - date.fromisoformat(rd["created"])).days
                if age < 90:
                    signals.append({"signal": "young_domain", "weight": 0.4, "detail": f"domain {apex} was registered {age} days ago (RDAP)"})
            except ValueError:
                pass
        if rd and "redact" in (rd.get("registrant") or "").lower() and t["category"] == "unknown":
            signals.append({"signal": "hidden_owner", "weight": 0.1, "detail": "registrant is redacted for an unknown vendor"})
        t["signals"] = signals
        t["domains"] = sorted(t["domains"])
    return tps
