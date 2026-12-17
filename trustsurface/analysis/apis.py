"""F3 API inventory: REST (OpenAPI), SOAP (WSDL) and GraphQL.

All requests here are 'probes' (low-intrusion GETs and one benign __typename query) and are allowed only
when the signed scope sets allow_probe. Nothing is guessed beyond a short list of well-known documentation paths.
"""
import json
import re

OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/api-docs"]
WSDL_PATHS = ["/?wsdl", "/ws?wsdl", "/services?wsdl", "/services/AccountService?wsdl", "/services/CustomerService?wsdl",
              "/services/PaymentService?wsdl"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql"]


def discover_apis(ctx, host: str, root_res):
    """Returns (apis, manifests). apis: list of dicts; manifests: exposed dependency manifests (package.json)."""
    apis, manifests = [], []

    for path in OPENAPI_PATHS:
        r = ctx.http(host, path, probe=True)
        if r and r.status == 200 and "json" in r.content_type:
            try:
                doc = json.loads(r.body)
            except ValueError:
                continue
            if "openapi" in doc or "swagger" in doc:
                ev = ctx.evidence("http", "openapi_document", host, {"path": path, "title": doc.get("info", {}).get("title"),
                                                                       "version": doc.get("info", {}).get("version")})
                schemes = doc.get("components", {}).get("securitySchemes", {}) or doc.get("securityDefinitions", {})
                auth = ", ".join(sorted({(s.get("scheme") or s.get("type") or "?") for s in schemes.values()})) or "none declared"
                notes = ["API documentation is publicly retrievable without authentication"]
                if auth == "none declared":
                    notes.append("no security scheme declared in the specification")
                apis.append({"kind": "rest", "url": f"https://{host}{path}", "version": doc.get("info", {}).get("version"), "auth": auth,
                             "doc_exposed": True, "risk_notes": notes, "evidence_id": ev,
                             "endpoints": len(doc.get("paths", {}))})
                break

    for path in WSDL_PATHS:
        r = ctx.http(host, path, probe=True)
        if r and r.status == 200 and "definitions" in r.body[:2000] and "wsdl" in r.body[:2000].lower():
            ev = ctx.evidence("http", "wsdl_document", host, {"path": path})
            name = re.search(r'name="([^"]+)"', r.body)
            apis.append({"kind": "soap", "url": f"https://{host}{path}", "version": None, "auth": "unknown (WSDL exposed)",
                         "doc_exposed": True, "evidence_id": ev,
                         "risk_notes": ["WSDL service description is publicly retrievable", f"service: {name.group(1) if name else 'unknown'}"]})
            break

    for path in GRAPHQL_PATHS:
        r = ctx.http(host, path, method="POST", body='{"query":"{__typename}"}', probe=True)
        if r and r.status == 200 and ("__typename" in r.body or '"data"' in r.body):
            ev = ctx.evidence("http", "graphql_endpoint", host, {"path": path, "response": r.body[:200]})
            apis.append({"kind": "graphql", "url": f"https://{host}{path}", "version": None, "auth": "none observed on benign query",
                         "doc_exposed": False, "evidence_id": ev,
                         "risk_notes": ["GraphQL endpoint answers an unauthenticated query"]})
            break

    if root_res and root_res.status == 200 and "json" in root_res.content_type and host.startswith("api.") and not any(a["kind"] == "rest" for a in apis):
        ev = ctx.evidence("http", "json_root", host, {"body": root_res.body[:200]})
        apis.append({"kind": "rest", "url": f"https://{host}/", "version": None, "auth": "unknown", "doc_exposed": False,
                     "risk_notes": ["JSON service on an api.* host without published specification"], "evidence_id": ev})

    r = ctx.http(host, "/package.json", probe=True)
    if r and r.status == 200 and "json" in r.content_type:
        try:
            pkg = json.loads(r.body)
        except ValueError:
            pkg = None
        if pkg and "dependencies" in pkg:
            ev = ctx.evidence("http", "exposed_manifest", host, {"path": "/package.json", "dependencies": pkg["dependencies"]})
            manifests.append({"path": "/package.json", "dependencies": pkg["dependencies"], "evidence_id": ev})
    return apis, manifests
