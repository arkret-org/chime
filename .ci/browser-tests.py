"""Run the Wasm transport against a loopback Station with real redirects."""
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Station(BaseHTTPRequestHandler):
    def respond(self, status, **headers):
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST")
        self.send_header("Access-Control-Allow-Headers", "Authorization,DPoP,Content-Type")
        self.send_header("Access-Control-Expose-Headers", "X-Arkret-Request-Id,Retry-After,Content-Encoding")
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.end_headers()

    def do_OPTIONS(self):
        self.respond(204)

    def do_POST(self):
        if self.path == "/redirected":
            self.server.followed = True
            self.respond(204)
            return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("Authorization") != "DPoP test" or self.headers.get("DPoP") != "proof":
            self.respond(401)
        elif body in (b"307", b"308"):
            self.respond(int(body), Location="/redirected")
        elif body == b"429":
            self.respond(429, Retry_After="4", X_Arkret_Request_Id="browser")
            self.wfile.write(bytes([255]))
        elif body == b"205":
            self.respond(204 if self.server.cancelled.wait(2) and not self.server.followed else 500)
        elif body == b"200":
            self.respond(200)
            self.wfile.write(bytes(1048577))
            self.wfile.flush()
            self.connection.settimeout(5)
            try:
                if not self.rfile.read(1):
                    self.server.cancelled.set()
            except ConnectionResetError:
                self.server.cancelled.set()
        else:
            self.respond(204)


with ThreadingHTTPServer(("127.0.0.1", 0), Station) as station:
    station.followed = False
    station.cancelled = threading.Event()
    threading.Thread(target=station.serve_forever, daemon=True).start()
    subprocess.run(
        ["cargo", "test", "--locked", "--lib", "--features", "http",
         "--target", "wasm32-unknown-unknown", "browser_tests"],
        env=dict(os.environ, CHIME_TEST_ORIGIN=f"http://127.0.0.1:{station.server_port}",
                 CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=os.getenv(
                     "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER", "wasm-bindgen-test-runner")),
        check=True,
    )
    if station.followed or not station.cancelled.wait(5):
        raise SystemExit("unexpected redirect or uncancelled response stream")
