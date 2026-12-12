"""
Lab C2 listener for Uncloak dataset collection.

Minimal, self-contained HTTPS listener that records every arrival with a
timestamp, which becomes the ground-truth schedule used to validate that the
extractor recovered the configured beacon interval.

Binds to loopback by default. Requires an explicit ``--bind`` to listen on a
lab interface, and refuses any address that is not loopback or RFC1918.

Usage:

    python dataset/c2/c2_server.py --port 8443 --tls \
        --log dataset/work/c2_arrivals.ndjson

Endpoints:

    POST /beacon?seq=N   beacon check-in
    POST /chaff?seq=N    decoy connection
    GET  /health         liveness
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

LOGGER = logging.getLogger("uncloak.dataset.c2_server")

LOCK = threading.Lock()


class ArrivalLog:
    """Append-only NDJSON log of listener arrivals."""

    def __init__(self, path: Optional[Path], max_requests: int = 0) -> None:
        self.path = path
        self.max_requests = max_requests
        self.count = 0
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")

    def append(self, record: dict[str, Any]) -> None:
        with LOCK:
            self.count += 1
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, separators=(",", ":")) + "\n")


class LabHandler(BaseHTTPRequestHandler):
    """Records every beacon and answers with a small fixed response."""

    server_version = "UncloakLab/1.0"
    # HTTP/1.1 keeps the connection open between check-ins. The collection
    # windowing stage groups bursts per flow, so an implant that holds one
    # connection produces a real beacon flow. With the HTTP/1.0 default the
    # listener closed after every response and every check-in became its own
    # one-burst flow, which no window can ever cover.
    protocol_version = "HTTP/1.1"
    arrival_log: ArrivalLog

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _record(self, kind: str) -> None:
        parsed = urlparse(self.path)
        seq = parse_qs(parsed.query).get("seq", ["-1"])[0]
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            length = 0
        if length:
            self.rfile.read(length)
        self.arrival_log.append({
            "ts": round(time.time(), 6),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kind": kind,
            "seq": seq,
            "bytes_in": length,
            "client": self.client_address[0] if self.client_address else "",
            "path": parsed.path,
        })

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        kind = "beacon" if parsed.path.startswith("/beacon") else ("chaff" if parsed.path.startswith("/chaff") else "other")
        self._record(kind)
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if self.arrival_log.max_requests and self.arrival_log.count >= self.arrival_log.max_requests:
            threading.Thread(target=self.server.shutdown, daemon=True).start()

    def do_GET(self) -> None:
        if urlparse(self.path).path == "/health":
            body = b'{"status":"ONLINE"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def assert_lab_bind(host: str) -> None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"bind address {host!r} must be an IP literal") from exc
    if not (address.is_loopback or address.is_private):
        raise ValueError(f"refusing to bind {host}: only loopback and RFC1918 are allowed")


def ensure_cert(cert: Path, key: Path) -> tuple[Path, Path]:
    """Generates a two-day self-signed certificate with openssl when absent."""
    if cert.is_file() and key.is_file():
        return cert, key
    cert.parent.mkdir(parents=True, exist_ok=True)
    key.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "2",
        "-subj", "/CN=lab.local", "-addext", "subjectAltName=IP:127.0.0.1",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if result.returncode != 0:
        raise RuntimeError(f"openssl failed: {result.stderr.strip()}")
    return cert, key


def build_server(
    host: str,
    port: int,
    log_path: Optional[Path],
    tls: bool,
    max_requests: int = 0,
    cert_dir: Path = Path("dataset/work/certs"),
) -> ThreadingHTTPServer:
    assert_lab_bind(host)
    handler = type("BoundLabHandler", (LabHandler,), {"arrival_log": ArrivalLog(log_path, max_requests)})
    server = ThreadingHTTPServer((host, port), handler)
    if tls:
        cert, key = ensure_cert(cert_dir / "lab.crt", cert_dir / "lab.key")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Uncloak lab C2 listener.")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--tls", action="store_true", help="Serve HTTPS with a generated self-signed certificate")
    parser.add_argument("--log", type=Path, default=Path("dataset/work/c2_arrivals.ndjson"))
    parser.add_argument("--max-requests", type=int, default=0, help="Stop after N requests, for tests")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    try:
        server = build_server(args.bind, args.port, args.log, args.tls, args.max_requests)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"cannot start listener: {exc}", file=sys.stderr)
        return 2

    scheme = "https" if args.tls else "http"
    LOGGER.info("Lab listener on %s://%s:%d (log %s)", scheme, args.bind, args.port, args.log)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
