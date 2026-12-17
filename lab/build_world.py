"""Builds the lab estate for the fictional organisation "Lab Bank Ltd".

Outputs (committed so the demo is reproducible):
  lab/world.json         what the outside world exposes (CT, DNS, RDAP, HTTP vhosts). The platform may read this.
  eval/ground_truth.json the planted truth. ONLY the evaluation harness may read this (leakage guard).

All names, IPs and ASNs are fictional: .example domains, RFC 5737 IPs, RFC 5398 documentation ASNs.
Run:  python lab/build_world.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORG = "lab-bank.example"
NOW = "2026-12-17"


def page(title, scripts=(), links=(), extra=""):
    s = "\n".join(scripts)
    a = "\n".join(f'<a href="{h}">{t}</a>' for h, t in links)
    return f"<!doctype html><html><head><title>{title}</title>\n{s}\n</head><body>\n<h1>{title}</h1>\n{a}\n{extra}\n</body></html>"


JQ = '<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>'
GTM = '<script async src="https://www.googletagmanager.com/gtag/js?id=G-LAB1234"></script>'
FONT = '<link href="https://fonts.googleapis.com/css?family=Roboto" rel="stylesheet">'
POLY = '<script src="https://cdn.polyfills-lab.example/polyfill.min.js"></script>'  # no SRI: planted risk
RZP = '<script src="https://checkout.razorpay.com/v1/checkout.js"></script>'
RZP_SRI = RZP  # vendor script, no SRI info needed

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Lab Bank Payments API", "version": "2.1.0"},
    "servers": [{"url": f"https://api.{ORG}/v2"}],
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearerAuth": []}],
    "paths": {"/accounts": {"get": {"summary": "List accounts"}}, "/payments": {"post": {"summary": "Create payment"}}},
}
WSDL = ('<?xml version="1.0"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
        'name="AccountService" targetNamespace="urn:labbank:accounts"><wsdl:portType name="AccountPort"/></wsdl:definitions>')
PKG = {"name": "devportal", "version": "0.9.3",
       "dependencies": {"express": "4.16.0", "lodash": "4.17.15", "minimist": "1.2.0"}}
TOMCAT_404 = ("<!doctype html><html><head><title>HTTP Status 404 - Not Found</title></head><body>"
              "<h1>HTTP Status 404 - Not Found</h1><hr/><h3>Apache Tomcat/9.0.30</h3></body></html>")

TLS_OK = {"version": "TLSv1.3", "alpn": ["h2", "http/1.1"], "issuer": "Lab CA R3", "not_after": "2027-06-01"}
TLS_NOH2 = {"version": "TLSv1.2", "alpn": ["http/1.1"], "issuer": "Lab CA R3", "not_after": "2027-02-14"}
TLS_OLD = {"version": "TLSv1.0", "alpn": ["http/1.1"], "issuer": "Lab CA R3", "not_after": "2026-12-30"}


def vhost(host, ip, server, routes, tls=TLS_OK, headers=None, ports=(443,), asn="AS64500"):
    return {"host": host, "ip": ip, "asn": asn, "server": server, "headers": headers or {},
            "tls": tls, "ports": list(ports), "routes": routes}


def html(body, status=200):
    return {"status": status, "content_type": "text/html", "body": body}


VHOSTS = [
    vhost(f"www.{ORG}", "198.51.100.10", "nginx/1.18.0 (Ubuntu)",
          {"/": html(page("Lab Bank | Personal Banking", [JQ, GTM, FONT, POLY],
                          [(f"https://netbanking.{ORG}/login", "Net Banking"), (f"https://support.{ORG}/", "Support")],
                          "<p>Welcome to Lab Bank.</p>"))}),
    vhost(f"netbanking.{ORG}", "198.51.100.20", "Apache/2.4.49 (Unix)",
          {"/": html(page("Lab Bank Net Banking Login", [RZP, POLY], [],
                          '<form action="/login" method="post"><input name="user"><input name="pw" type="password"></form>'))},
          tls=TLS_NOH2),
    vhost(f"api.{ORG}", "198.51.100.30", "nginx/1.24.0",
          {"/": {"status": 200, "content_type": "application/json", "body": '{"service":"payments-api","status":"ok"}'},
           "/openapi.json": {"status": 200, "content_type": "application/json", "body": json.dumps(OPENAPI)},
           "/docs": html(page("Lab Bank Payments API Docs", [], [], "<div id='swagger-ui'></div>"))}),
    vhost(f"uat.{ORG}", "198.51.100.41", "Apache/2.4.49 (Unix)",
          {"/": html(page("Lab Bank Net Banking - UAT", [GTM], [], "<p>UAT build 4.2 - not for production use</p>"))},
          tls=TLS_NOH2, headers={"X-Environment": "uat"}),
    vhost(f"dev-portal.{ORG}", "198.51.100.42", "nginx/1.24.0",
          {"/": html(page("Lab Bank Developer Portal (DEV)", [], [], "<p>Internal developer portal - dev build</p>")),
           "/graphql": {"status": 200, "content_type": "application/json", "body": '{"data":{"__typename":"Query"}}'},
           "/package.json": {"status": 200, "content_type": "application/json", "body": json.dumps(PKG)}},
          headers={"X-Powered-By": "Express"}),
    vhost(f"legacy-soap.{ORG}", "198.51.100.50", "",
          {"/": {"status": 404, "content_type": "text/html", "body": TOMCAT_404},
           "/services/AccountService?wsdl": {"status": 200, "content_type": "text/xml", "body": WSDL}},
          tls=TLS_OLD, headers={}),
    vhost(f"old-cards.{ORG}", "198.51.100.60", "nginx/1.14.0 (Ubuntu)",
          {"/": html(page("Lab Bank Legacy Cards Portal", [JQ], [], "<p>Card services</p>"))},
          tls=TLS_NOH2, headers={"X-Powered-By": "PHP/7.2.10"}),
]
HOSTS = [v["host"] for v in VHOSTS]

CERTS = [
    {"cn": f"www.{ORG}", "san": [f"www.{ORG}", f"netbanking.{ORG}", f"api.{ORG}", ORG],
     "issuer": "Lab CA R3", "org": "Lab Bank Ltd", "not_before": "2026-06-01", "not_after": "2027-06-01"},
    {"cn": f"uat.{ORG}", "san": [f"uat.{ORG}", f"dev-portal.{ORG}"], "issuer": "Lab CA R3", "org": "Lab Bank Ltd",
     "not_before": "2026-02-14", "not_after": "2027-02-14"},
    {"cn": f"legacy-soap.{ORG}", "san": [f"legacy-soap.{ORG}", f"old-cards.{ORG}"], "issuer": "Lab CA R3",
     "org": "Lab Bank Ltd", "not_before": "2025-12-30", "not_after": "2026-12-30"},
    {"cn": f"support.{ORG}", "san": [f"support.{ORG}"], "issuer": "Lab CA R3", "org": "Lab Bank Ltd",
     "not_before": "2026-09-01", "not_after": "2027-09-01"},
]
# CT keyword search also returns lookalikes (these are NOT the bank's).
CT_KEYWORD_EXTRA = [
    {"cn": "lab-bank-login.example", "san": ["lab-bank-login.example", "www.lab-bank-login.example"],
     "issuer": "Free CA", "org": "", "not_before": "2026-12-10", "not_after": "2027-03-10"},
    {"cn": "labbank-promo.example", "san": ["labbank-promo.example", "offers.labbank-promo.example"],
     "issuer": "Free CA", "org": "Promo Holdings Pvt Ltd", "not_before": "2026-08-01", "not_after": "2027-08-01"},
]

DNS = {
    f"www.{ORG}": {"A": ["198.51.100.10"]},
    f"netbanking.{ORG}": {"A": ["198.51.100.20"]},
    f"api.{ORG}": {"A": ["198.51.100.30"]},
    f"uat.{ORG}": {"A": ["198.51.100.41"]},
    f"dev-portal.{ORG}": {"A": ["198.51.100.42"]},
    f"legacy-soap.{ORG}": {"A": ["198.51.100.50"]},
    f"old-cards.{ORG}": {"A": ["198.51.100.60"]},
    f"support.{ORG}": {"CNAME": ["labbank.zendesk.com."]},
    ORG: {"A": ["198.51.100.10"], "MX": ["10 mx1.mailhost-lab.example."], "NS": ["ns1.lab-bank.example.", "ns2.lab-bank.example."],
          "TXT": ["v=spf1 include:_spf.mailhost-lab.example ~all"]},
    "lab-bank-login.example": {"A": ["203.0.113.77"]},
    "labbank-promo.example": {"A": ["203.0.113.88"]},
    "offers.labbank-promo.example": {"A": ["203.0.113.88"]},
    "labbank-old.example": {"A": ["198.51.100.10"]},
    "oldportal." + ORG: {},  # historical, no longer resolves
}

RDAP_DOMAIN = {
    ORG: {"registrant": "Lab Bank Ltd", "created": "2009-03-02", "registrar": "Lab Registrar", "nameservers": ["ns1.lab-bank.example"]},
    "labbank-old.example": {"registrant": "Lab Bank Ltd", "created": "2012-05-20", "registrar": "Lab Registrar", "nameservers": ["ns1.lab-bank.example"]},
    "lab-bank-login.example": {"registrant": "REDACTED FOR PRIVACY", "created": "2026-12-10", "registrar": "Cheap Registrar", "nameservers": ["ns.shady-dns.example"]},
    "labbank-promo.example": {"registrant": "Promo Holdings Pvt Ltd", "created": "2026-08-01", "registrar": "Cheap Registrar", "nameservers": ["ns.promo-dns.example"]},
    "polyfills-lab.example": {"registrant": "REDACTED FOR PRIVACY", "created": "2026-12-02", "registrar": "Cheap Registrar", "nameservers": ["ns.shady-dns.example"]},
}
RDAP_IP = {
    "198.51.100.0/24": {"org": "Lab Bank Ltd", "asn": "AS64500", "country": "IN"},
    "203.0.113.0/24": {"org": "Anonymous Hosting Ltd", "asn": "AS64511", "country": "ZZ"},
}
WAYBACK = [f"oldportal.{ORG}", f"www.{ORG}", f"netbanking.{ORG}", "labbank-old.example"]

DECLARED = [f"www.{ORG}", f"netbanking.{ORG}", f"api.{ORG}", f"support.{ORG}"]
SERVICES = {
    "Retail Net Banking": {"criticality": 1.0, "hosts": [f"netbanking.{ORG}", f"api.{ORG}"]},
    "Cards Services": {"criticality": 0.8, "hosts": [f"old-cards.{ORG}", f"legacy-soap.{ORG}"]},
    "Public Website": {"criticality": 0.4, "hosts": [f"www.{ORG}"]},
    "Customer Support": {"criticality": 0.3, "hosts": [f"support.{ORG}"]},
    "Engineering Sandbox": {"criticality": 0.15, "hosts": [f"uat.{ORG}", f"dev-portal.{ORG}"]},
}

WORLD = {
    "org": {"name": "Lab Bank Ltd", "domains": [ORG, "labbank-old.example"], "asns": ["AS64500"],
            "keywords": ["lab-bank", "labbank", "lab bank"], "ip_orgs": ["Lab Bank Ltd"]},
    "declared_inventory": DECLARED,
    "business_services": SERVICES,
    "ct": {"certs": CERTS, "keyword_extra": CT_KEYWORD_EXTRA},
    "dns": DNS,
    "rdap_domain": RDAP_DOMAIN,
    "rdap_ip": RDAP_IP,
    "wayback": WAYBACK,
    "vhosts": VHOSTS,
    "as_of": NOW,
}

TRUTH = {
    "note": "Planted ground truth for evaluation only. The platform must never read this file.",
    "org_hosts": sorted(HOSTS + [f"support.{ORG}", f"oldportal.{ORG}", ORG]),
    "decoys": ["lab-bank-login.example", "labbank-promo.example", "offers.labbank-promo.example", "www.lab-bank-login.example"],
    "attributed_extra_domains": ["labbank-old.example"],
    "shadow": [f"uat.{ORG}", f"dev-portal.{ORG}", f"legacy-soap.{ORG}", f"old-cards.{ORG}"],
    "env": {f"www.{ORG}": "production", f"netbanking.{ORG}": "production", f"api.{ORG}": "production",
            f"uat.{ORG}": "uat", f"dev-portal.{ORG}": "development", f"legacy-soap.{ORG}": "production",
            f"old-cards.{ORG}": "production"},
    "apis": {f"api.{ORG}": "rest", f"legacy-soap.{ORG}": "soap", f"dev-portal.{ORG}": "graphql"},
    "tech": {f"www.{ORG}": {"nginx": "1.18.0", "jquery": "1.12.4"},
             f"netbanking.{ORG}": {"apache_httpd": "2.4.49"},
             f"api.{ORG}": {"nginx": "1.24.0"},
             f"uat.{ORG}": {"apache_httpd": "2.4.49"},
             f"dev-portal.{ORG}": {"express": None},
             f"legacy-soap.{ORG}": {"tomcat": "9.0.30"},
             f"old-cards.{ORG}": {"nginx": "1.14.0", "php": "7.2.10", "jquery": "1.12.4"}},
    "third_parties": ["Google Tag Manager", "jQuery CDN", "Google Fonts", "Razorpay", "Zendesk", "cdn.polyfills-lab.example"],
    "risky_third_party": "cdn.polyfills-lab.example",
    # Designer-labelled applicability of every (host, product, CVE) candidate the version rules can produce.
    # Labels were fixed from the lab's designed configuration BEFORE any AI-judge output was generated.
    # True = the vulnerability is really exploitable in the lab as configured.
    "cve_labels": {
        f"netbanking.{ORG}|CVE-2021-41773": True, f"netbanking.{ORG}|CVE-2021-42013": True,
        f"netbanking.{ORG}|CVE-2021-44790": False,   # mod_lua not loaded
        f"uat.{ORG}|CVE-2021-41773": True, f"uat.{ORG}|CVE-2021-42013": True,
        f"uat.{ORG}|CVE-2021-44790": False,          # mod_lua not loaded
        f"www.{ORG}|CVE-2021-23017": False,          # no resolver directive; distro package patched
        f"www.{ORG}|CVE-2022-41741": False, f"www.{ORG}|CVE-2022-41742": False,   # mp4 module not enabled
        f"www.{ORG}|CVE-2019-11358": True, f"www.{ORG}|CVE-2020-11022": True, f"www.{ORG}|CVE-2020-11023": True,  # jQuery 1.12.4 in use
        f"old-cards.{ORG}|CVE-2021-23017": False,    # no resolver directive
        f"old-cards.{ORG}|CVE-2022-41741": False, f"old-cards.{ORG}|CVE-2022-41742": False, f"old-cards.{ORG}|CVE-2018-16845": False,  # no mp4 module
        f"old-cards.{ORG}|CVE-2019-9511": False, f"old-cards.{ORG}|CVE-2019-9513": False, f"old-cards.{ORG}|CVE-2019-9516": False,   # HTTP/2 off
        f"old-cards.{ORG}|CVE-2018-16843": False, f"old-cards.{ORG}|CVE-2018-16844": False,                                         # HTTP/2 off
        f"old-cards.{ORG}|CVE-2019-11043": True,     # nginx + PHP-FPM with the vulnerable fastcgi_split_path_info config
        f"old-cards.{ORG}|CVE-2019-11358": True, f"old-cards.{ORG}|CVE-2020-11022": True, f"old-cards.{ORG}|CVE-2020-11023": True,
        f"legacy-soap.{ORG}|CVE-2020-1938": False,   # AJP connector disabled
        f"legacy-soap.{ORG}|CVE-2020-9484": False,   # no PersistentManager/FileStore session persistence
    },
    # Designer's (subjective) reviewer order, written from the planted facts, not from the scoring formula.
    "risk_top3_set": [f"netbanking.{ORG}", f"old-cards.{ORG}", f"uat.{ORG}"],
    "dependency_vulns_expected": {f"dev-portal.{ORG}": ["lodash", "minimist"]},
    "changes_for_monitoring_test": ["new_asset", "version_change", "new_third_party"],
}

if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(ROOT))
    from trustsurface.scope import sign_scope

    (ROOT / "lab").mkdir(exist_ok=True)
    (ROOT / "eval").mkdir(exist_ok=True)
    (ROOT / "scope").mkdir(exist_ok=True)
    customer = {k: WORLD.pop(k) for k in ("declared_inventory", "business_services")}
    (ROOT / "lab" / "world.json").write_text(json.dumps(WORLD, indent=1), encoding="utf-8")
    (ROOT / "eval" / "ground_truth.json").write_text(json.dumps(TRUTH, indent=1), encoding="utf-8")
    # Customer-supplied inputs (not "the outside world"): signed scope, declared inventory, business service map.
    scope = {"org": "Lab Bank Ltd", "mode": "lab", "domains": [ORG, "labbank-old.example"], "allow_probe": True,
             "declared_inventory": customer["declared_inventory"], "issued": NOW,
             "note": "Lab scope: fictional estate on localhost. Probing allowed because every target is owned by the tester."}
    (ROOT / "scope" / "lab_scope.json").write_text(json.dumps(sign_scope(scope), indent=1), encoding="utf-8")
    (ROOT / "scope" / "business_services.json").write_text(json.dumps(customer["business_services"], indent=1), encoding="utf-8")
    print("wrote lab/world.json, eval/ground_truth.json, scope/lab_scope.json, scope/business_services.json")
