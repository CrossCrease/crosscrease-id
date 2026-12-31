# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 CrossCrease (https://github.com/CrossCrease). Additional terms: see NOTICE.
"""HTTP front end: POST /v1 with a JSON body; nginx terminates TLS in front of it."""
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import html
import urllib.parse

from .discord import Discord
from .service import MAX_BODY, Service

API_PATH = "/v1"
REGISTER_LIMIT = 5          # new IDs per address
REGISTER_WINDOW = 3600      # per hour
SIGNIN_LIMIT = 30           # sign-ins per address per hour (wrong passwords are also limited per name)


def _write_private(folder, path, text):
    """Key files: readable by the service's user only (the server is shared with other sites)."""
    folder.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        file.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# The page the browser shows after Discord sends the player back (no player data in it).
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{title}</title><style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#181b21;color:#e8ecf2;
font:17px/1.5 "Segoe UI",system-ui,sans-serif}} main{{max-width:28em;padding:2em;text-align:center}}
h1{{font-size:1.4em;margin:0 0 .4em;color:{colour}}} p{{margin:0;color:#aab3c0}}</style></head>
<body><main><h1>CrossCreaseNet</h1><p>{text}</p></main></body></html>"""


class Config:
    """config/servers.json ({"nhl20": "<key>", ...}) and config/ticket-key, data/crosscrease-id.sqlite3."""

    def __init__(self, root):
        self.root = Path(root)
        self.config = self.root / "config"
        self.data = self.root / "data"

    def servers_file(self):
        return self.config / "servers.json"

    def server_keys(self):
        path = self.servers_file()
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    def add_server(self, game):
        keys = self.server_keys()
        keys[game] = secrets.token_hex(32)
        _write_private(self.config, self.servers_file(), json.dumps(keys, indent=2) + "\n")
        return keys[game]

    def ticket_key(self):
        path = self.config / "ticket-key"
        if not path.exists():
            _write_private(self.config, path, secrets.token_hex(32) + "\n")
        return path.read_text(encoding="ascii").strip()

    def database(self):
        self.data.mkdir(parents=True, exist_ok=True)
        return self.data / "crosscrease-id.sqlite3"

    def service(self):
        return Service(self.database(), self.server_keys(), self.ticket_key(), Discord.from_file(self.config / "discord.json"))


class RegisterLimit:
    def __init__(self, limit=REGISTER_LIMIT):
        self.lock = threading.Lock()
        self.seen = {}
        self.limit = limit

    def allow(self, address, now):
        with self.lock:
            if len(self.seen) > 10000:  # forget addresses whose window is over
                self.seen = {a: s for a, s in self.seen.items() if s and s[-1] > now - REGISTER_WINDOW}
            stamps = [t for t in self.seen.get(address, []) if t > now - REGISTER_WINDOW]
            if len(stamps) >= self.limit:
                self.seen[address] = stamps
                return False
            self.seen[address] = stamps + [now]
            return True


def make_handler(service, limit, signin_limit=None):
    signin_limit = signin_limit or RegisterLimit(SIGNIN_LIMIT)

    class Handler(BaseHTTPRequestHandler):
        server_version = "CrossCreaseID"
        sys_version = ""

        def log_message(self, fmt, *args):
            # Bodies hold signatures and names; log only the request line and status.
            pass

        def _send(self, status, value):
            body = json.dumps(value, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _address(self):
            # Behind nginx (the only supported setup) every request comes from loopback and nginx
            # must REPLACE X-Real-IP with the client address (proxy_set_header X-Real-IP
            # $remote_addr); the service must listen on loopback only.
            remote = self.client_address[0]
            forwarded = self.headers.get("X-Real-IP")
            return forwarded if forwarded and remote in ("127.0.0.1", "::1") else remote

        def _page(self, ok, text):
            body = PAGE.format(colour="#8cc0f2" if ok else "#f0be5a", title="CrossCreaseNet",
                               text=html.escape(text)).encode()
            self.send_response(200 if ok else 400)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == API_PATH + "/health":
                return self._send(200, {"ok": True})
            if self.path == API_PATH + "/public/looking":
                # Read-only, no sign-in: for crosscrease.com (nginx may cache it for a few seconds).
                try:
                    return self._send(200, service.public_looking())
                except Exception:
                    return self._send(503, {"error": "Try again."})
            url = urllib.parse.urlsplit(self.path)
            if url.path == API_PATH + "/discord/callback":
                query = urllib.parse.parse_qs(url.query)
                first = lambda key: (query.get(key) or [None])[0]
                ok, text = service.discord_callback(first("state"), first("code"), first("error"))
                return self._page(ok, text)
            self._send(404, {"error": "Not found."})

        def do_POST(self):
            if self.path != API_PATH:
                return self._send(404, {"error": "Not found."})
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or int(length) > MAX_BODY:
                return self._send(413, {"error": "Request too large."})
            raw = self.rfile.read(int(length))
            # Limits on the parsed request (a byte search could be dodged with other spacing).
            try:
                op = json.loads(raw).get("op")
            except (ValueError, AttributeError, UnicodeError):
                op = None
            address = self._address()
            if op == "register" and not limit.allow(address, time.time()):
                return self._send(429, {"error": "Too many new CrossCrease IDs from this address; try again later."})
            if op in ("signin", "signin_code", "discord_start") and not signin_limit.allow(address, time.time()):
                return self._send(429, {"error": "Too many sign-ins from this address; try again later."})
            status, value = service.handle(raw, address=address)
            self._send(status, value)

    return Handler


def serve(config, host, port):
    service = config.service()
    server = ThreadingHTTPServer((host, port), make_handler(service, RegisterLimit()))
    print(f"CrossCrease ID service on http://{host}:{port}{API_PATH}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
