#!/usr/bin/env python3
"""Serve the dashboard demo locally, mirroring the PRISM layout.

    python scripts/serve.py            # http://localhost:8000

Maps / -> web/index.html and /static/* -> web/*, with triage.js served
from demo/ so the browser logic has a single source of truth.
"""
import http.server
import os
import socketserver

ROOT = os.path.join(os.path.dirname(__file__), "..")


class Handler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        path = path.split("?")[0].split("#")[0]
        if path in ("/", "/index.html"):
            return os.path.join(ROOT, "web", "index.html")
        if path == "/static/js/triage.js":
            return os.path.join(ROOT, "demo", "triage.js")
        if path.startswith("/static/"):
            return os.path.join(ROOT, "web", path[len("/static/"):])
        return os.path.join(ROOT, "web", path.lstrip("/"))

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    with socketserver.TCPServer(("", port), Handler) as httpd:
        print(f"Bug Bounty Triage demo at http://localhost:{port}")
        httpd.serve_forever()
