"""Lab web server: one process, many virtual hosts, driven by lab/world.json (or the runtime copy).
Binds to 127.0.0.1 only. It serves fixed content; it implements nothing exploitable.

Run:  python -m lab.server
"""
import json
import sys
import time
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from trustsurface.config import LAB_PORT  # noqa: E402
from trustsurface.world import load_world  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _serve(self):
        host = (self.headers.get("Host", "") or "").split(":")[0].lower()
        vh = next((v for v in load_world()["vhosts"] if v["host"] == host), None)
        if vh is None:
            self.send_response_only(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        route = vh["routes"].get(self.path) or vh["routes"].get(self.path.split("?")[0])
        if route is None:
            route = {"status": 404, "content_type": "text/plain", "body": "not found"}
        body = route["body"].encode()
        self.send_response_only(route["status"])
        self.send_header("Date", formatdate(usegmt=True))
        if vh.get("server"):
            self.send_header("Server", vh["server"])
        for k, v in vh.get("headers", {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", route["content_type"])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _serve


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", LAB_PORT), Handler)
    print(f"lab server on http://127.0.0.1:{LAB_PORT} (vhosts: {len(load_world()['vhosts'])})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
