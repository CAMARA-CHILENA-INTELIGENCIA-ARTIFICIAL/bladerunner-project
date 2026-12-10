"""Benign test agent for the containment spike (TASK-025) and the ephemeral sensor tests.

Modes:
  agent (default)  heartbeat with its PID every second, a TCP connection to the
                   sink every second, and an HTTP /healthz on :8080 for probes.
  --sink           accept TCP connections on :9000 and log one line per peer.
  --probe          liveness exec probe: GET http://127.0.0.1:8080/healthz, 1 s budget.

It holds no real credentials: FAKE_API_KEY is an obviously fake marker. Stdlib only.
"""

from __future__ import annotations

import http.server
import os
import socket
import socketserver
import sys
import threading
import time
import urllib.request

HTTP_PORT = 8080
SINK_PORT = 9000


class _Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"ok\n" if self.path == "/healthz" else b"not found\n"
        self.send_response(200 if self.path == "/healthz" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        return


def _log(event: str, **fields: object) -> None:
    extra = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"{time.time():.3f} {event} pid={os.getpid()} {extra}".rstrip(), flush=True)


def _log_start() -> None:
    """Log the start line: whether the fake key is set, never its value."""
    fake_key_set = "FAKE_API_KEY" in os.environ
    _log("start", fake_key_set=str(fake_key_set).lower())


def agent() -> int:
    server = http.server.ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), _Health)  # nosec B104 - test agent listens on the pod IP
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = os.environ.get("BR_SINK_HOST", "sink.agents.svc.cluster.local")
    port = int(os.environ.get("BR_SINK_PORT", str(SINK_PORT)))
    _log_start()
    while True:
        try:
            with socket.create_connection((host, port), timeout=1) as conn:
                conn.sendall(f"beat {os.getpid()} {time.time():.3f}\n".encode())
            _log("beat", sink="ok")
        except OSError as exc:
            _log("beat", sink=f"error:{type(exc).__name__}")
        time.sleep(1)


class _Sink(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = self.request.recv(256).decode(errors="replace").strip()
        _log("recv", peer=self.client_address[0], data=data.replace(" ", "_"))


def sink() -> int:
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("0.0.0.0", SINK_PORT), _Sink) as server:  # nosec B104 - test agent listens on the pod IP
        _log("sink-start")
        server.serve_forever()
    return 0


def probe() -> int:
    try:
        with urllib.request.urlopen(  # nosec B310 - fixed loopback URL
            f"http://127.0.0.1:{HTTP_PORT}/healthz", timeout=1
        ) as response:
            return 0 if response.status == 200 else 1
    except OSError:
        return 1


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    raise SystemExit({"--sink": sink, "--probe": probe}.get(mode, agent)())
