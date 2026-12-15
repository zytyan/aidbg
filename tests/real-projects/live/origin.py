"""Loopback catalog origin. Read the current deployment on every request."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys


class Catalog(BaseHTTPRequestHandler):
    def do_GET(self):
        revision = Path("revision").read_text().strip()
        if revision == "maintenance":
            self.send_error(503)
            return
        etag = f'"{revision}"'
        unchanged = self.headers.get("If-None-Match") == etag
        self.send_response(304 if unchanged else 200)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "max-age=2")
        self.end_headers()
        if not unchanged:
            self.wfile.write(f"{sys.argv[2]} {revision}".encode())


HTTPServer(("127.0.0.1", int(sys.argv[1])), Catalog).serve_forever()
