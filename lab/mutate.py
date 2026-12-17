"""Mutates the lab estate (writes data/world_runtime.json) so continuous monitoring has something to detect.

  python -m lab.mutate apply   -> a new shadow host appears, netbanking Apache is upgraded 2.4.49 -> 2.4.51,
                                   the public site starts loading a new analytics vendor
  python -m lab.mutate reset   -> back to the baseline estate
The lab server and the lab transport pick the change up on their next request (mtime-based reload).
"""
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from trustsurface.config import WORLD_PATH  # noqa: E402
from trustsurface.world import RUNTIME_PATH  # noqa: E402

ORG = "lab-bank.example"


def apply():
    w = json.loads(Path(WORLD_PATH).read_text(encoding="utf-8"))
    w = copy.deepcopy(w)
    for v in w["vhosts"]:
        if v["host"] == f"netbanking.{ORG}":
            v["server"] = "Apache/2.4.51 (Unix)"
        if v["host"] == f"www.{ORG}":
            body = v["routes"]["/"]["body"]
            v["routes"]["/"]["body"] = body.replace("</head>", '<script src="https://static.hotjar.com/c/hotjar-123.js"></script>\n</head>')
    host = f"promo.{ORG}"
    w["vhosts"].append({
        "host": host, "ip": "198.51.100.70", "asn": "AS64500", "server": "nginx/1.22.0", "headers": {},
        "tls": {"version": "TLSv1.3", "alpn": ["h2", "http/1.1"], "issuer": "Lab CA R3", "not_after": "2027-11-01"}, "ports": [443],
        "routes": {"/": {"status": 200, "content_type": "text/html",
                         "body": '<!doctype html><html><head><title>Lab Bank Promotions</title>'
                                 '<script src="https://cdn.newtracker-lab.example/t.js"></script></head><body><form action="/win"><input name="mobile"></form></body></html>'}}})
    w["dns"][host] = {"A": ["198.51.100.70"]}
    w["ct"]["certs"].append({"cn": host, "san": [host], "issuer": "Lab CA R3", "org": "Lab Bank Ltd", "not_before": "2026-12-16", "not_after": "2027-12-16"})
    w["rdap_domain"]["newtracker-lab.example"] = {"registrant": "REDACTED FOR PRIVACY", "created": "2026-12-12", "registrar": "Cheap Registrar", "nameservers": []}
    RUNTIME_PATH.parent.mkdir(exist_ok=True)
    RUNTIME_PATH.write_text(json.dumps(w, indent=1), encoding="utf-8")
    return "applied"


def reset():
    if RUNTIME_PATH.exists():
        RUNTIME_PATH.unlink()
    return "reset"


if __name__ == "__main__":
    print({"apply": apply, "reset": reset}[sys.argv[1]]())
