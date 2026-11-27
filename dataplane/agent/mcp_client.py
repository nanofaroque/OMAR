"""Stdlib MCP client (protocol 2026-07-28) that talks to servers via the gateway.

Each MCP server is configured by its real URL (``http://github:8084/mcp``).
Requests are sent to the gateway instead, with the server's authority in the
``Host`` header; Envoy forwards to whatever ``Host`` names. The client names
its tenant and chat in ``params._meta`` and may add tags to it there; the gateway keeps
the chat's tags and strips both keys before the server sees the request.
"""

from __future__ import annotations

import itertools
import json
import sys
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import mcpwire as w

CLIENT_INFO = {"name": "guardrails-agent", "version": "0.1.0"}


class McpError(Exception):
    """A JSON-RPC error response (protocol-level, not a tool failure)."""

    def __init__(self, status: int, error: dict):
        super().__init__(f"HTTP {status}: {error.get('code')} {error.get('message')}")
        self.status = status
        self.code = error.get("code")
        self.data = error.get("data")


@dataclass
class McpClient:
    name: str
    url: str
    gateway: str
    trace: bool = False
    chat_id: str | None = None
    tenant_id: str | None = None

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        self.authority = parts.netloc
        self.path = parts.path or "/mcp"
        self._ids = itertools.count(1)

    def request(self, method: str, params: dict | None = None, tags: list[str] = ()) -> dict:
        """Send one request; return its ``result`` or raise :class:`McpError`.
        ``tags`` are added to the chat (they can't be removed)."""
        params = dict(params or {})
        params["_meta"] = {
            w.META_PROTOCOL_VERSION: w.PROTOCOL_VERSION,
            w.META_CLIENT_INFO: CLIENT_INFO,
            w.META_CLIENT_CAPABILITIES: {},
        }
        if self.tenant_id:
            params["_meta"][w.META_TENANT_ID] = self.tenant_id
        if self.chat_id:
            params["_meta"][w.META_CHAT_ID] = self.chat_id
        if tags:
            params["_meta"][w.META_TAGS] = list(tags)
        message = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params}
        headers = {
            "host": self.authority,
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            w.H_PROTOCOL_VERSION: w.PROTOCOL_VERSION,
            w.H_METHOD: method,
        }
        if method in w.NAME_BEARING:
            headers[w.H_NAME] = str(params[w.NAME_BEARING[method]])
        self._trace(">>>", f"POST {self.authority}{self.path}", headers, message)

        req = Request(
            self.gateway.rstrip("/") + self.path,
            data=json.dumps(message).encode(),
            headers=headers,
            method="POST",
        )
        try:
            with urlopen(req, timeout=20) as resp:
                status, ctype, raw = resp.status, resp.headers.get("content-type", ""), resp.read()
        except HTTPError as err:
            with err:
                status, ctype, raw = err.code, err.headers.get("content-type", ""), err.read()

        reply = _decode(ctype, raw, message["id"])
        self._trace("<<<", f"HTTP {status}", None, reply)
        if reply is None:
            raise McpError(status, {"message": raw.decode("utf-8", "replace")[:200] or "empty response"})
        if "error" in reply:
            raise McpError(status, reply["error"])
        return reply["result"]

    def discover(self) -> dict:
        return self.request("server/discover")

    def list_tools(self) -> list[dict]:
        return self.request("tools/list")["tools"]

    def call_tool(self, name: str, arguments: dict, tags: list[str] = ()) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments}, tags)

    def _trace(self, arrow: str, line: str, headers: dict | None, body: Any) -> None:
        if not self.trace:
            return
        print(f"    {arrow} [{self.name}] {line}", file=sys.stderr)
        for key, value in (headers or {}).items():
            if key not in ("content-type", "accept"):
                print(f"        {key}: {value}", file=sys.stderr)
        print(f"        {json.dumps(body)}", file=sys.stderr)


def _decode(content_type: str, raw: bytes, rpc_id: int) -> dict | None:
    """JSON body, or the matching response inside an SSE stream."""
    text = raw.decode("utf-8", "replace")
    if "text/event-stream" in content_type:
        for event in text.split("\n\n"):
            data = "\n".join(l[5:].lstrip() for l in event.splitlines() if l.startswith("data:"))
            try:
                msg = json.loads(data) if data else None
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("id") == rpc_id:
                return msg
        return None
    try:
        msg = json.loads(text)
    except json.JSONDecodeError:
        return None
    return msg if isinstance(msg, dict) and ("result" in msg or "error" in msg) else None
