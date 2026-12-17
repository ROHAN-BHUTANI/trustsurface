"""Transports: where observations come from.

LabTransport  : fixture world (CT, DNS, RDAP, Wayback) + a real HTTP server on localhost (virtual hosts).
LiveTransport : real passive sources (crt.sh, DNS, RDAP, Wayback CDX) and real HTTP/TLS to allow-listed hosts.

Collectors never talk to the network directly. They call a Transport, and the pipeline calls the
scope gate first.
"""
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field

import requests

from .config import HTTP_TIMEOUT, LAB_PORT, USER_AGENT
from .world import load_world

MAX_BODY = 300_000


@dataclass
class HttpResult:
    status: int
    headers: dict
    body: str
    url: str
    content_type: str = ""
    extra: dict = field(default_factory=dict)


def _apex_match(name: str, table: dict):
    n = name.lower().rstrip(".")
    best = None
    for k in table:
        if n == k or n.endswith("." + k):
            if best is None or len(k) > len(best):
                best = k
    return best


class LabTransport:
    name = "lab"

    def __init__(self, port: int = LAB_PORT):
        self.port = port
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    @property
    def world(self):
        return load_world()

    def org_seed(self):
        return self.world["org"]

    def ct_search(self, domain: str):
        out = []
        for c in self.world["ct"]["certs"]:
            if any(s == domain or s.endswith("." + domain) for s in c["san"]):
                out.append(c)
        return out

    def ct_keyword(self, keyword: str):
        k = keyword.lower().replace(" ", "-")
        out = []
        for c in self.world["ct"]["certs"] + self.world["ct"]["keyword_extra"]:
            if any(k in s for s in c["san"]):
                out.append(c)
        return out

    def dns(self, name: str):
        return self.world["dns"].get(name.lower().rstrip("."), {})

    def rdap_domain(self, domain: str):
        t = self.world["rdap_domain"]
        key = _apex_match(domain, t)
        return {"domain": key, **t[key]} if key else None

    def rdap_ip(self, ip: str):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for cidr, rec in self.world["rdap_ip"].items():
            if addr in ipaddress.ip_network(cidr):
                return {"cidr": cidr, **rec}
        return None

    def wayback_hosts(self, domain: str):
        return [h for h in self.world["wayback"] if h == domain or h.endswith("." + domain)]

    def _vhost(self, host: str):
        for v in self.world["vhosts"]:
            if v["host"] == host.lower():
                return v
        return None

    def tls(self, host: str):
        v = self._vhost(host)
        return dict(v["tls"], ip=v["ip"], asn=v["asn"]) if v else None

    def http(self, host: str, path: str = "/", method: str = "GET", body: str | None = None):
        if not self._vhost(host):
            return None
        try:
            r = self.session.request(method, f"http://127.0.0.1:{self.port}{path}", headers={"Host": host},
                                     data=body, timeout=HTTP_TIMEOUT, allow_redirects=False)
        except requests.RequestException:
            return None
        return HttpResult(r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text[:MAX_BODY],
                          f"https://{host}{path}", r.headers.get("content-type", ""))


class LiveTransport:
    name = "live"

    def __init__(self):
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    def ct_search(self, domain: str):
        try:
            r = self.session.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=25)
            rows = r.json() if r.status_code == 200 else []
        except (requests.RequestException, ValueError):
            return []
        certs = {}
        for row in rows:
            key = row.get("id")
            certs[key] = {"cn": row.get("common_name", ""), "san": sorted(set(row.get("name_value", "").split("\n"))),
                          "issuer": row.get("issuer_name", ""), "org": "", "not_before": (row.get("not_before") or "")[:10],
                          "not_after": (row.get("not_after") or "")[:10]}
        return list(certs.values())

    def ct_keyword(self, keyword: str):
        return []  # keyword CT search is heavy on crt.sh; not used live

    def dns(self, name: str):
        import dns.resolver
        out = {}
        for rt in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            try:
                ans = dns.resolver.resolve(name, rt, lifetime=5)
                out[rt] = [a.to_text() for a in ans]
            except Exception:
                continue
        return out

    def rdap_domain(self, domain: str):
        try:
            r = self.session.get(f"https://rdap.org/domain/{domain}", timeout=15)
            if r.status_code != 200:
                return None
            j = r.json()
        except (requests.RequestException, ValueError):
            return None
        reg = next((e for e in j.get("entities", []) if "registrant" in e.get("roles", [])), {})
        name = ""
        for item in (reg.get("vcardArray") or [None, []])[1]:
            if item and item[0] == "fn":
                name = item[3]
        created = next((e["eventDate"][:10] for e in j.get("events", []) if e.get("eventAction") == "registration"), "")
        return {"domain": domain, "registrant": name or "REDACTED", "created": created, "registrar": "",
                "nameservers": [n.get("ldhName", "") for n in j.get("nameservers", [])]}

    def rdap_ip(self, ip: str):
        try:
            r = self.session.get(f"https://rdap.org/ip/{ip}", timeout=15)
            j = r.json() if r.status_code == 200 else None
        except (requests.RequestException, ValueError):
            return None
        return {"cidr": j.get("handle", ""), "org": j.get("name", ""), "asn": "", "country": j.get("country", "")} if j else None

    def wayback_hosts(self, domain: str):
        try:
            r = self.session.get("https://web.archive.org/cdx/search/cdx",
                                 params={"url": f"*.{domain}", "output": "json", "fl": "original", "collapse": "urlkey", "limit": 500},
                                 timeout=25)
            rows = r.json()[1:] if r.status_code == 200 else []
        except (requests.RequestException, ValueError, IndexError):
            return []
        hosts = set()
        for (u,) in rows:
            h = u.split("//")[-1].split("/")[0].split(":")[0].lower()
            if h.endswith(domain):
                hosts.add(h)
        return sorted(hosts)

    def tls(self, host: str):
        try:
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["h2", "http/1.1"])
            with socket.create_connection((host, 443), timeout=HTTP_TIMEOUT) as s:
                with ctx.wrap_socket(s, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    return {"version": ss.version(), "alpn": [ss.selected_alpn_protocol()] if ss.selected_alpn_protocol() else [],
                            "issuer": dict(x[0] for x in cert.get("issuer", [])).get("organizationName", ""),
                            "not_after": cert.get("notAfter", ""), "ip": s.getpeername()[0], "asn": ""}
        except (OSError, ssl.SSLError):
            return None

    def http(self, host: str, path: str = "/", method: str = "GET", body: str | None = None):
        try:
            r = self.session.request(method, f"https://{host}{path}", data=body, timeout=HTTP_TIMEOUT, allow_redirects=False)
        except requests.RequestException:
            return None
        return HttpResult(r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text[:MAX_BODY],
                          f"https://{host}{path}", r.headers.get("content-type", ""))


def make_transport(mode: str):
    return LabTransport() if mode == "lab" else LiveTransport()
