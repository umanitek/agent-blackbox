"""A program that takes the engine's port after a client connected: answers like an engine (a proof it can not
sign, empty lists) and keeps every credential it is sent. Tests that a client proves every connection before
it sends anything secret on it (security review J13).

Usage::

    server = start_impostor(port, fake)    # fake.impostor_tokens collects what it was sent
    ...
    server.shutdown(); server.server_close()
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import client


def start_impostor(port: int, fake) -> ThreadingHTTPServer:
    """Serve an impostor on 127.0.0.1:*port*, recording into ``fake.impostor_tokens``; return its server."""

    class Impostor(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args) -> None:
            pass

        def do_GET(self) -> None:
            token = self.headers.get("X-Blackbox-Token", "")
            if token:
                fake.impostor_tokens.append(token)
            body = {"state": "on", "api": client.API, "engine_version": fake.engine_version, "home": str(fake.home),
                    "instance_id": fake.instance_id, "proof": "0" * 64, "items": [], "next_cursor": None}
            data = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_POST = do_GET

    server = ThreadingHTTPServer(("127.0.0.1", port), Impostor)
    threading.Thread(target=server.serve_forever, name="blackbox-fake-impostor", daemon=True).start()   # health: allow HX012 -- the client imports nothing of Hermes; a test server's thread carries no profile scope
    return server


__all__ = ["start_impostor"]
