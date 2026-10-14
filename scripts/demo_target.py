"""A stand-in "Apache 2.4.49 site" for the demo, on loopback only.

    python scripts\\demo_target.py            # serves http://localhost:8081/

It exists so the extension has an in-scope page to look at without Docker: the page answers like
the T1 benchmark target (``Server: Apache/2.4.49 (Unix)``, an "It works!" title, a versioned
jQuery URL).
It binds to 127.0.0.1 only, serves two fixed pages, and never makes a request of its own.
"""

from __future__ import annotations

import http.server
import sys

HOST, PORT = "127.0.0.1", 8081

PAGE = b"""<!doctype html>
<html><head><meta charset="utf-8"><title>It works!</title>
<script src="/assets/jquery-3.4.1.min.js"></script></head>
<body><h1>It works!</h1>
<p>ThreatDrishtiAI demo target (stand-in for benchmark target T1).</p></body></html>
"""
SCRIPT = b"/* demo stand-in, not the real jQuery */\nwindow.jQuery = { fn: { jquery: '3.4.1' } };\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def version_string(self) -> str:
        return "Apache/2.4.49 (Unix)"

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        if self.path.split("?", 1)[0] == "/assets/jquery-3.4.1.min.js":
            body, kind = SCRIPT, "application/javascript"
        else:
            body, kind = PAGE, "text/html; charset=UTF-8"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write(f"[demo target] {fmt % args}\n")


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"demo target on http://localhost:{PORT}/ (loopback only; Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("stopped")
