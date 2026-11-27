"""Minimal MCP server (protocol 2026-07-28, Streamable HTTP, stateless).

Implements the wire behaviour of the official SDK's server for the subset we
need: ``server/discover``, ``tools/list``, ``tools/call`` and ``ping`` on
``POST /mcp``, JSON responses only. Every request is validated the same way
the SDK does: per-request ``_meta`` envelope, header/body agreement, and
protocol version, in that order.

Tool results follow the spec's structured-content rules: a tool with an
``outputSchema`` returns ``structuredContent`` that is validated against it,
plus the same JSON serialized in a text block for older clients.

Each tool handler returns a ``ToolResult``: its structured content plus its
own result ``_meta``. Every tool must put provenance in that ``_meta``, built
with ``CallContext.provenance``; the server checks it against
``PROVENANCE_SCHEMA`` the same way it checks ``outputSchema``.

The gateway's decision headers are copied into each result's ``_meta`` so the
effect of the policy is observable from the client.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping

from . import protocol as w

LOG = logging.getLogger("mcp")

_JSON_TYPES: dict[str, Callable[[Any], bool]] = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
}


CLASSIFICATIONS = ("public", "internal", "confidential", "highly-confidential")

# Shape of _meta["dev.guardrails/provenance"] on every successful tools/call result.
PROVENANCE_SCHEMA = {
    "type": "object",
    "properties": {
        # Filled in from the request by CallContext.provenance.
        "server": {
            "type": "object",
            "properties": {"name": {"type": "string"}, "version": {"type": "string"}},
            "required": ["name", "version"],
            "additionalProperties": False,
        },
        "tool": {"type": "string"},
        "requestId": {},
        "generatedAt": {"type": "string", "format": "date-time"},
        "argumentNames": {"type": "array", "items": {"type": "string"}},
        "contentHash": {"type": "string", "description": "sha256 of structuredContent as canonical JSON"},
        "traceparent": {"type": "string"},
        # Supplied by the tool.
        "origin": {"type": "string", "description": "Where the data comes from (URN)"},
        "classification": {"type": "string", "enum": list(CLASSIFICATIONS)},
        "details": {"type": "object", "description": "Tool-specific provenance"},
    },
    "required": ["server", "tool", "requestId", "generatedAt", "argumentNames",
                 "contentHash", "origin", "classification", "details"],
    "additionalProperties": False,
}


@dataclass(frozen=True)
class ToolResult:
    """What a tool handler returns: ``structuredContent`` and the result's ``_meta``."""

    structured: Any
    meta: dict


@dataclass(frozen=True)
class CallContext:
    """The request a handler is serving. Handlers use it to build provenance."""

    server: dict
    tool: str
    request_id: Any
    arguments: dict
    traceparent: str | None = None

    def provenance(self, structured: Any, *, origin: str, classification: str, details: dict) -> dict:
        """Provenance for ``structured``. Argument names only, never values, so
        it can be logged or forwarded without leaking the inputs."""
        canonical = json.dumps(structured, sort_keys=True, separators=(",", ":"))
        prov: dict = {
            "server": {"name": self.server["name"], "version": self.server["version"]},
            "tool": self.tool,
            "requestId": self.request_id,
            "generatedAt": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "argumentNames": sorted(self.arguments),
            "contentHash": "sha256:" + hashlib.sha256(canonical.encode()).hexdigest(),
            "origin": origin,
            "classification": classification,
            "details": details,
        }
        if self.traceparent:
            prov["traceparent"] = self.traceparent
        return prov


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    input_schema: dict
    handler: Callable[[dict, CallContext], ToolResult]
    output_schema: dict | None = None
    annotations: dict = field(default_factory=dict)

    def describe(self) -> dict:
        out = {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.output_schema:
            out["outputSchema"] = self.output_schema
        if self.annotations:
            out["annotations"] = self.annotations
        return out

    def validate(self, arguments: dict) -> str | None:
        """Check call arguments against ``inputSchema``."""
        missing = [k for k in self.input_schema.get("required", []) if k not in arguments]
        if missing:
            return f"missing required argument(s): {', '.join(missing)}"
        return check_schema(self.input_schema, arguments, "arguments")

    def validate_output(self, structured: Any) -> str | None:
        """Servers MUST return structured content that conforms to ``outputSchema``."""
        if not self.output_schema:
            return None
        problem = check_schema(self.output_schema, structured, "result")
        return f"output does not match outputSchema ({problem})" if problem else None


def _check_meta(meta: dict) -> str | None:
    """Every tool result must carry well-formed provenance."""
    if w.META_PROVENANCE not in meta:
        return f"result _meta is missing {w.META_PROVENANCE!r}"
    problem = check_schema(PROVENANCE_SCHEMA, meta[w.META_PROVENANCE], "provenance")
    return f"provenance does not match its schema ({problem})" if problem else None


def check_schema(schema: dict, value: Any, path: str) -> str | None:
    """The JSON Schema subset our tools use: type, required, properties,
    additionalProperties: false, items, enum, minimum, maximum."""
    kind = schema.get("type")
    check = _JSON_TYPES.get(kind or "")
    if check and not check(value):
        return f"{path} must be of type {kind}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{path} must be one of {schema['enum']}"
    if "minimum" in schema and value < schema["minimum"]:
        return f"{path} must be >= {schema['minimum']}"
    if "maximum" in schema and value > schema["maximum"]:
        return f"{path} must be <= {schema['maximum']}"
    if kind == "object":
        props = schema.get("properties", {})
        missing = [k for k in schema.get("required", []) if k not in value]
        if missing:
            return f"{path} is missing {', '.join(missing)}"
        for key, item in value.items():
            if key in props:
                problem = check_schema(props[key], item, f"{path}.{key}")
                if problem:
                    return problem
            elif schema.get("additionalProperties") is False:
                return f"{path} has unexpected property {key!r}"
    if kind == "array" and "items" in schema:
        for i, item in enumerate(value):
            problem = check_schema(schema["items"], item, f"{path}[{i}]")
            if problem:
                return problem
    return None


class McpServer:
    def __init__(self, name: str, title: str, version: str, tools: list[Tool]):
        self.info = {"name": name, "title": title, "version": version}
        self.tools = {tool.name: tool for tool in tools}

    # -- transport-independent core: (headers, body) -> (status, message) --

    def handle(self, headers: Mapping[str, str], body: bytes) -> tuple[int, dict | None]:
        try:
            msg = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return 400, w.error(None, w.PARSE_ERROR, "Parse error")
        if not isinstance(msg, dict):
            return 400, w.error(
                None, w.INVALID_REQUEST, "Body must be a single JSON-RPC request or notification object"
            )
        rpc_id = msg.get("id")
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return 400, w.error(rpc_id, w.INVALID_REQUEST, "Invalid JSON-RPC message")
        if "id" not in msg:
            return 202, None  # notification: acknowledged, nothing to act on

        rejection = self._check_envelope(msg, headers)
        if rejection:
            code, message, data = rejection
            return w.ERROR_HTTP_STATUS[code], w.error(rpc_id, code, message, data)

        params = msg.get("params") or {}
        gateway = {
            "decision": headers.get("x-sensitivity-decision", "-"),
            "redactions": int(headers.get("x-sensitivity-redactions", "0") or 0),
        }
        if method == "server/discover":
            payload = {
                "capabilities": {"tools": {"listChanged": False}},
                "supportedVersions": list(w.SUPPORTED_VERSIONS),
                "cacheScope": "private",
                "ttlMs": 0,
            }
        elif method == "tools/list":
            payload = {
                "tools": [tool.describe() for tool in self.tools.values()],
                "cacheScope": "private",
                "ttlMs": 0,
            }
        elif method == "tools/call":
            payload = self._call(rpc_id, params)
            payload.setdefault("_meta", {})[w.META_GATEWAY] = {
                **gateway,
                "arguments_as_received": params.get("arguments"),
            }
            LOG.info(
                "tools/call %s isError=%s gateway=%s",
                params.get("name"),
                payload["isError"],
                gateway["decision"],
            )
        elif method == "ping":
            payload = {}
        else:
            return 404, w.error(rpc_id, w.METHOD_NOT_FOUND, "Method not found", method)

        payload["resultType"] = "complete"
        payload.setdefault("_meta", {})[w.META_SERVER_INFO] = self.info
        return 200, w.result(rpc_id, payload)

    def _check_envelope(self, msg: dict, headers: Mapping[str, str]):
        """The SDK's validation ladder; first failure wins."""
        if msg["method"] == "initialize":
            requested = (msg.get("params") or {}).get("protocolVersion")
            return (
                w.UNSUPPORTED_PROTOCOL_VERSION,
                "Unsupported protocol version",
                {"supported": list(w.SUPPORTED_VERSIONS), "requested": requested},
            )
        params = msg.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            return (
                w.INVALID_PARAMS,
                f"params._meta must be an object carrying the required {w.META_PROTOCOL_VERSION!r} "
                f"and {w.META_CLIENT_CAPABILITIES!r} envelope keys",
                None,
            )
        missing = [k for k in (w.META_PROTOCOL_VERSION, w.META_CLIENT_CAPABILITIES) if k not in meta]
        if missing:
            return (
                w.INVALID_PARAMS,
                f"params._meta is missing the required envelope key(s): {', '.join(missing)}",
                None,
            )
        version = meta[w.META_PROTOCOL_VERSION]
        if headers.get(w.H_PROTOCOL_VERSION) != version:
            return (
                w.HEADER_MISMATCH,
                f"{w.H_PROTOCOL_VERSION} header does not match the request envelope's protocol version",
                None,
            )
        if headers.get(w.H_METHOD) != msg["method"]:
            return (w.HEADER_MISMATCH, f"{w.H_METHOD} header does not match the request body's method", None)
        name_key = w.NAME_BEARING.get(msg["method"])
        if name_key and params.get(name_key) is not None and headers.get(w.H_NAME) != params[name_key]:
            return (
                w.HEADER_MISMATCH,
                f"{w.H_NAME} header does not match the request body's {name_key!r} parameter",
                None,
            )
        if not isinstance(version, str):
            return (w.INVALID_PARAMS, "the protocol-version envelope value must be a string", None)
        if version not in w.SUPPORTED_VERSIONS:
            return (
                w.UNSUPPORTED_PROTOCOL_VERSION,
                "Unsupported protocol version",
                {"supported": list(w.SUPPORTED_VERSIONS), "requested": version},
            )
        return None

    def _call(self, rpc_id: Any, params: dict) -> dict:
        name = params.get("name")
        tool = self.tools.get(name)
        if tool is None:
            return w.tool_error(f"Unknown tool: {name}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return w.tool_error(f"Error executing tool {name}: arguments must be an object")
        problem = tool.validate(arguments)
        if problem:
            return w.tool_error(f"Error executing tool {name}: {problem}")
        ctx = CallContext(self.info, name, rpc_id, arguments, (params.get("_meta") or {}).get("traceparent"))
        try:
            result = tool.handler(arguments, ctx)
        except Exception as exc:  # tool failures are results the model can see
            LOG.exception("tool %s failed", name)
            return w.tool_error(f"Error executing tool {name}: {exc}")
        problem = tool.validate_output(result.structured) or _check_meta(result.meta)
        if problem:
            LOG.error("tool %s returned a bad result: %s", name, problem)
            return w.tool_error(f"Error executing tool {name}: {problem}")
        # The text block is the serialized structured content, for clients
        # that only read ``content``.
        out = {"content": [{"type": "text", "text": json.dumps(result.structured)}], "isError": False,
               "_meta": dict(result.meta)}
        if tool.output_schema:
            out["structuredContent"] = result.structured
        return out

    # -- HTTP transport --

    def http_handler(self) -> type[BaseHTTPRequestHandler]:
        server = self
        allowed_origins = {o for o in os.environ.get("MCP_ALLOWED_ORIGINS", "").split(",") if o}

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, payload: dict | None, extra: dict | None = None) -> None:
                body = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(status)
                if payload is not None:
                    self.send_header("content-type", "application/json")
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _not_post(self) -> None:
                if self.path.split("?")[0] == "/healthz" and self.command == "GET":
                    self._send(200, {"status": "ok"})
                elif self.path.split("?")[0] == "/mcp":
                    # Stateless server: no standalone SSE stream, no sessions to delete.
                    self._send(405, None, {"allow": "POST"})
                else:
                    self._send(404, None)

            do_GET = do_DELETE = _not_post

            def _read_body(self) -> bytes:
                if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
                    chunks = bytearray()
                    while True:
                        size = int(self.rfile.readline().strip().split(b";")[0] or b"0", 16)
                        if size == 0:
                            self.rfile.readline()
                            return bytes(chunks)
                        chunks += self.rfile.read(size)
                        self.rfile.readline()
                length = int(self.headers.get("content-length") or 0)
                return self.rfile.read(length) if length else b""

            def do_POST(self) -> None:
                if self.path.split("?")[0] != "/mcp":
                    self._send(404, None)
                    return
                # DNS-rebinding protection required by the Streamable HTTP spec.
                origin = self.headers.get("origin")
                if origin and origin not in allowed_origins:
                    self._send(403, w.error(None, w.INVALID_REQUEST, "Origin not allowed"))
                    return
                body = self._read_body()
                headers = {k.lower(): v for k, v in self.headers.items()}
                status, payload = server.handle(headers, body)
                self._send(status, payload)

            def log_message(self, fmt: str, *args) -> None:
                LOG.debug(fmt, *args)

        return Handler

    def serve(self, default_port: int) -> None:
        logging.basicConfig(
            level=os.environ.get("LOG_LEVEL", "INFO"),
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
        port = int(os.environ.get("PORT", default_port))
        LOG.info("%s MCP server (%s) on 0.0.0.0:%d/mcp", self.info["name"], w.PROTOCOL_VERSION, port)
        ThreadingHTTPServer(("0.0.0.0", port), self.http_handler()).serve_forever()
