"""Short-lived loopback bridge. Local credential vault, not a web login server."""

import base64
import json
import secrets
import socket
import time
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.resources import files
from socketserver import TCPServer
from typing import Any

from .errors import fail, require


def _b64(value: bytes) -> str:
    """Encode public options without confidentiality."""
    return base64.b64encode(value).decode("ascii")


class _Handler(BaseHTTPRequestHandler):
    server: "_Bridge"

    def log_message(self, *args: Any) -> None:
        """Suppress request logs. Does not control the browser."""
        pass

    def setup(self) -> None:
        """Limit individual reads. Does not prevent local denial of service."""
        self.request.settimeout(3)
        super().setup()

    def _reply(self, code: int, data: bytes = b"", mime: str = "application/json") -> None:
        """Limit caching and origin exposure. No remote TLS."""
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
            "style-src 'unsafe-inline'; connect-src 'self'; script-src 'nonce-"
            + self.server.nonce
            + "'",
        )
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _reject(self, code: int) -> None:
        """Close invalid requests. No credential processing."""
        # Closing with unread request bytes can reset the socket on Windows.
        # Send the error first, then discard a bounded amount without parsing it.
        self.close_connection = True
        self._reply(code)
        try:
            self.connection.shutdown(socket.SHUT_WR)
            stop = time.monotonic() + 0.2
            remaining = 8192
            while remaining and (budget := stop - time.monotonic()) > 0:
                self.connection.settimeout(budget)
                chunk = self.rfile.read1(remaining)
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass

    def do_GET(self) -> None:
        """Serve the local page only. Does not return the token."""
        if self.headers.get("Host") != self.server.host or self.path != "/":
            return self._reject(404)
        html = files("xsiar").joinpath("passkey.html").read_bytes()
        self._reply(
            200,
            html.replace(b"__NONCE__", self.server.nonce.encode()),
            "text/html; charset=utf-8",
        )

    def do_POST(self) -> None:
        """Require origin, session token and bounds. Trust the local browser."""
        srv = self.server
        if (
            self.headers.get("Host") != srv.host
            or self.headers.get("Origin") != "http://" + srv.host
            or self.headers.get("Content-Type") != "application/json"
            or "Transfer-Encoding" in self.headers
            or not secrets.compare_digest(
                self.headers.get("X-Xsiar", "").encode(), srv.token.encode()
            )
        ):
            return self._reject(403)
        try:
            if any(
                len(self.headers.get_all(k, [])) != 1
                for k in ("Host", "Origin", "Content-Type", "X-Xsiar", "Content-Length")
            ):
                return self._reject(400)
            n = int(self.headers.get("Content-Length", "-1"))
            if not 0 < n <= 4096:
                return self._reject(400)
            raw = self.rfile.read(n)
            if len(raw) != n:
                return self._reply(400)
            data = json.loads(raw)
            if not isinstance(data, dict):
                return self._reply(400)
            if self.path == "/request":
                return self._reply(200, srv.options)
            if self.path == "/cancel":
                srv.done = True
                return self._reply(200)
            if self.path != "/result":
                return self._reply(404)
            if set(data) != {"id", "value", "flags"}:
                return self._reply(400)
            cid = base64.b64decode(data["id"], validate=True)
            secret = base64.b64decode(data["value"], validate=True)
            if (
                not 1 <= len(cid) <= 1023
                or len(secret) != 32
                or secret == bytes(32)
                or (srv.cid and cid != srv.cid)
            ):
                return self._reply(400)
            if type(data["flags"]) is not int or not 0 <= data["flags"] <= 255:
                return self._reply(400)
            srv.result = (cid, secret, data["flags"])
            srv.done = True
            self._reply(200)
        except (ValueError, KeyError, TypeError, RecursionError):
            return self._reply(400)


class _Bridge(HTTPServer):
    host: str
    token: str
    nonce: str
    cid: bytes | None
    options: bytes
    result: tuple[bytes, bytes, int] | None
    done: bool

    def server_bind(self) -> None:
        """Bind loopback without DNS lookups. Does not authenticate processes."""
        # HTTPServer normally does a blocking reverse lookup. This endpoint is
        # bound to IPv4 loopback only and always uses the localhost WebAuthn RP.
        TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Suppress request tracebacks. Does not retry failed requests."""
        # Do not log request data or secrets for disconnected local clients.
        pass


def browser_passkey(
    credential: bytes | None,
    salt: bytes,
    *,
    opener: Callable[[str], bool] | None = None,
    timeout: int = 180,
) -> tuple[bytes, bytes, int]:
    """Request a PRF secret through a trusted local browser and verified authenticator."""
    require(len(salt) == 32 and (credential is None or 1 <= len(credential) <= 1023))
    with _Bridge(("127.0.0.1", 0), _Handler) as srv:
        srv.host = f"localhost:{srv.server_port}"
        srv.token = secrets.token_urlsafe(32)
        srv.nonce = secrets.token_urlsafe(24)
        srv.cid = credential
        srv.options = json.dumps(
            dict(
                id=_b64(credential or b""),
                salt=_b64(salt),
                user=_b64(secrets.token_bytes(32)),
            )
        ).encode()
        srv.result = None
        srv.done = False
        srv.timeout = 0.25
        deadline = time.monotonic() + timeout
        if not (opener or webbrowser.open_new_tab)(f"http://{srv.host}/#{srv.token}"):
            fail()
        while not srv.done and time.monotonic() < deadline:
            srv.handle_request()
        if srv.result is None:
            fail()
        return srv.result
