"""Control plane HTTP server.

Serves each module's routes; today the PAP's (``pap/api.py``):

    /v1/tenants/{tenantId}/policies[/{policyId}]   tenants' Cedar policies
    GET /healthz

If ``CONTROLPLANE_TOKEN`` is set, every /v1 request needs
``Authorization: Bearer <token>``.

    python -m controlplane
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .pap import api as pap_api
from .pap.store import PolicyStore
from .web import MAX_BODY, ApiError, Request, Route

LOG = logging.getLogger("controlplane")


def make_handler(store: PolicyStore, token: str | None = None) -> type[BaseHTTPRequestHandler]:
    routes: list[Route] = [*pap_api.routes(store)]

    class Handler(BaseHTTPRequestHandler):
        _started: float | None = None

        def _send(self, status: int, payload: dict | None = None, headers: dict | None = None) -> None:
            if self._started is not None:
                self._log_call(status)
            body = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(status)
            if payload is not None:
                self.send_header("content-type", "application/json")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _dispatch(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/healthz" and self.command == "GET":
                self._send(200, {"status": "ok"})
                return
            # Every API call is logged once, before its reply goes out
            # (/healthz is not: Docker polls it).
            self._started = time.monotonic()
            try:
                self._route(path)
            finally:
                if self._started is not None:  # no reply was sent: the handler crashed
                    self._log_call(500)

        def _log_call(self, status: int) -> None:
            LOG.info(
                "%s %s -> %d %.1fms client=%s agent=%s",
                self.command, self.path, status, (time.monotonic() - self._started) * 1000,
                self.client_address[0], self.headers.get("user-agent", "-"),
            )
            self._started = None

        def _route(self, path: str) -> None:
            try:
                for pattern, handle in routes:
                    if match := pattern.match(path):
                        break
                else:
                    raise ApiError(404, "not found")
                if token and not hmac.compare_digest(
                    self.headers.get("authorization", ""), f"Bearer {token}"
                ):
                    raise ApiError(401, "missing or invalid bearer token")
                length = int(self.headers.get("content-length") or 0)
                if length > MAX_BODY:
                    raise ApiError(413, f"body larger than {MAX_BODY} bytes")
                request = Request(self.command, self.headers, self.rfile.read(length) if length else b"")
                self._send(*handle(request, **match.groupdict()))
            except ApiError as exc:
                self._send(exc.status, {"error": str(exc)})

        do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = _dispatch

        def log_message(self, fmt: str, *args) -> None:
            LOG.debug(fmt, *args)

    return Handler


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    store = PolicyStore(os.environ.get("DB_PATH", "controlplane.db"))
    if os.environ.get("SEED_DIR"):
        LOG.info("seeded %d policies from %s", store.seed(os.environ["SEED_DIR"]), os.environ["SEED_DIR"])
    port = int(os.environ.get("PORT", "8090"))
    handler = make_handler(store, os.environ.get("CONTROLPLANE_TOKEN") or None)
    LOG.info("control plane on 0.0.0.0:%d (modules: pap)", port)
    ThreadingHTTPServer(("0.0.0.0", port), handler).serve_forever()
