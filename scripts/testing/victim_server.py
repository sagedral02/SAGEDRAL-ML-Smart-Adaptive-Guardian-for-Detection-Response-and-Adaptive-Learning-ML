#!/usr/bin/env python3
"""Lab VICTIM web server — concurrent (threaded) + a dynamic endpoint.

Replaces `python -m http.server` for realistic attack testing:
- ThreadingHTTPServer: holds many concurrent connections (needed for a REAL
  Slowloris test — the single-threaded http.server only accepts ~5).
- GET /            -> static page
- GET /search?q=.. -> reflects q (a parameter target for sqlmap / WebAttack;
  intentionally simple, lab-only, serves no real database).

Run on the VICTIM (Windows or Linux):
    python victim_server.py --port 80
Keep the window open during tests. Ctrl+C to stop.
"""
import argparse
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PAGE = ("<html><body><h1>SAGEDRAL-ML Lab Victim</h1>"
        "<form action=/search><input name=q><button>search</button></form>"
        "</body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "SAGEDRAL-LabVictim/1.0"
    protocol_version = "HTTP/1.1"

    def _send(self, body: str, code: int = 200):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/search":
            q = parse_qs(parsed.query).get("q", [""])[0]
            # Reflective echo — a target surface for lab WebAttack probes.
            self._send(f"<html><body>Results for: {html.escape(q)}</body></html>")
        else:
            self._send(PAGE)

    def log_message(self, fmt, *args):
        pass  # quiet; the sensor/log is what matters


def main():
    p = argparse.ArgumentParser(description="Threaded lab victim web server")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--bind", default="0.0.0.0")
    a = p.parse_args()
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    srv.daemon_threads = True
    print(f"[+] Victim server (threaded) di http://{a.bind}:{a.port}/  (Ctrl+C untuk stop)")
    print(f"    GET /  dan  GET /search?q=...")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] stop.")
        srv.shutdown()


if __name__ == "__main__":
    main()
