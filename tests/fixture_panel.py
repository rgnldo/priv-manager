"""Inert launcher fixture. No application managers or host networking tools."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import secrets
import signal

parser = argparse.ArgumentParser()
parser.add_argument("--fixture-version", required=True)
parser.add_argument("--read-only", action="store_true")
args, _ = parser.parse_known_args()
token = secrets.token_urlsafe(32)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path != "/api/health" or self.headers.get("Authorization") != "Bearer " + token:
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps({
            "ok": True, "app": "priv-manager", "pid": os.getpid(),
            "version": args.fixture_version, "read_only": args.read_only,
        }).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def terminate(*_):
    raise SystemExit(0)


signal.signal(signal.SIGTERM, terminate)
server = HTTPServer(("127.0.0.1", 0), Handler)
print(f"Acesso privado: http://127.0.0.1:{server.server_port}/#{token}", flush=True)
try:
    server.serve_forever(poll_interval=0.1)
finally:
    server.server_close()
