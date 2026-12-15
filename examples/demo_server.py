"""Loopback-only demonstration. All credentials shown here are synthetic."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json


class Demo(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/leak":
            payload = {"password": "synthetic-demo-password"}
        else:
            payload = {"status": "ok", "message": "Safe example response"}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print("Synthetic demo listening at http://127.0.0.1:8000", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 8000), Demo).serve_forever()
