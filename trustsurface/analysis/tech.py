"""F5 technology and version detection. Every detection keeps product, version, evidence and confidence."""
import re

SERVER_PRODUCTS = {
    "apache": ("apache_httpd", "web_server"), "nginx": ("nginx", "web_server"), "microsoft-iis": ("iis", "web_server"),
    "openresty": ("openresty", "web_server"), "lighttpd": ("lighttpd", "web_server"), "gunicorn": ("gunicorn", "app_server"),
    "tomcat": ("tomcat", "app_server"), "apache-coyote": ("tomcat", "app_server"),
}
DISTRO = {"ubuntu": "ubuntu", "debian": "debian", "centos": "centos", "red hat": "rhel", "rhel": "rhel", "fedora": "fedora"}
LIBS = ["jquery", "bootstrap", "angular", "lodash", "moment", "vue", "react"]
LIB_RE = re.compile(r"(?P<lib>jquery|bootstrap|angular|lodash|moment|vue|react)(?:[.-]?(?:ui|min|core))*[-@./]?v?(?P<ver>\d+\.\d+(?:\.\d+)?)?", re.I)
CDN_HEADERS = {"cf-ray": "Cloudflare", "x-amz-cf-id": "Amazon CloudFront", "x-akamai-transformed": "Akamai", "x-sucuri-id": "Sucuri WAF",
               "x-cdn": "CDN", "x-azure-ref": "Azure Front Door"}
CDN_SERVER = {"cloudflare": "Cloudflare", "akamaighost": "Akamai", "cloudfront": "Amazon CloudFront", "awselb": "AWS ELB"}


def _title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def script_urls(html: str):
    return re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html, re.I)


def detect(res, evidence_id: int):
    """res: HttpResult for GET /. Returns (technologies, infra_hints, page)."""
    techs, infra = [], {}
    h = res.headers
    server = h.get("server", "")
    ctx_os = {}
    for k, v in DISTRO.items():
        if f"({k}" in server.lower():
            ctx_os = {"os": v, "distro_backports": True}
    if "(unix)" in server.lower():
        ctx_os = {"os": "unix", "distro_backports": False}

    def add(product, category, version, conf, how, context=None):
        techs.append({"product": product, "category": category, "version": version, "confidence": conf,
                      "context": context or {}, "evidence_id": evidence_id, "how": how})

    for m in re.finditer(r"([A-Za-z][\w.\-]*)/(\d+(?:\.\d+)*)", server):
        prod, cat = SERVER_PRODUCTS.get(m.group(1).lower(), (m.group(1).lower(), "web_server"))
        add(prod, cat, m.group(2), 0.9, f"Server header '{server}'", ctx_os)
    if server and not techs:
        key = server.split("/")[0].lower().strip()
        if key in SERVER_PRODUCTS:
            add(SERVER_PRODUCTS[key][0], SERVER_PRODUCTS[key][1], None, 0.5, f"Server header '{server}' (no version)", ctx_os)
        for k, v in CDN_SERVER.items():
            if k in server.lower():
                infra["cdn_waf"] = v
    xpb = h.get("x-powered-by", "")
    m = re.match(r"PHP/(\d+(?:\.\d+)*)", xpb)
    if m:
        add("php", "language", m.group(1), 0.9, f"X-Powered-By '{xpb}'", {})
    elif xpb.lower().startswith("express"):
        add("express", "framework", None, 0.7, f"X-Powered-By '{xpb}' (no version)", {})
    elif xpb:
        add(xpb.split("/")[0].lower(), "framework", (re.findall(r"[\d.]+", xpb) or [None])[0], 0.7, f"X-Powered-By '{xpb}'", {})
    body = res.body or ""
    m = re.search(r"Apache Tomcat/(\d+\.\d+\.\d+)", body)
    if m:
        add("tomcat", "app_server", m.group(1), 0.85, "error page body names Apache Tomcat", {})
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]+)?', body, re.I)
    if m:
        add("wordpress", "cms", m.group(1), 0.85, "meta generator tag", {})
    seen = set()
    for src in script_urls(body):
        fname = src.split("?")[0].rsplit("/", 1)[-1]
        mm = LIB_RE.search(fname)
        if mm and mm.group("lib").lower() not in seen:
            seen.add(mm.group("lib").lower())
            ver = mm.group("ver")
            add(mm.group("lib").lower(), "js_library", ver, 0.8 if ver else 0.45, f"script file name '{fname}' on this page", {})
    for k, v in CDN_HEADERS.items():
        if k in h:
            infra["cdn_waf"] = v
    if h.get("via"):
        infra.setdefault("proxy_via", h["via"])
    for k in ("strict-transport-security", "content-security-policy", "x-frame-options"):
        infra[k.replace("-", "_")] = bool(h.get(k))
    page = {"title": _title(body), "text": re.sub(r"<[^>]+>", " ", body), "headers": h, "evidence_id": evidence_id, "html": body}
    return techs, infra, page
