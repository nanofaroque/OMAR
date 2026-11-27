"""MCP wire-format constants the tool servers need (protocol 2026-07-28).

The servers stand in for third-party MCP servers, so they depend on the MCP
spec only, not on gateway code. Values match the official MCP SDK
(``mcp_types``); the gateway keeps its own copy in ``dataplane/mcpwire``, and
the dataplane's end-to-end tests catch any drift between the two.
"""

from __future__ import annotations

from typing import Any

PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_VERSIONS = (PROTOCOL_VERSION,)

# HTTP headers (lowercase). The method and tool name are mirrored from the
# body; a server must reject a request whose headers disagree with it.
H_PROTOCOL_VERSION = "mcp-protocol-version"
H_METHOD = "mcp-method"
H_NAME = "mcp-name"

# params._meta / result._meta keys defined by MCP.
META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"

# Ours (reverse-DNS prefix, as the spec asks for non-MCP keys).
META_PREFIX = "dev.guardrails/"
# Where a tool result came from: server, tool, origin, classification, hash.
# The gateway tags the chat with the classification.
META_PROVENANCE = META_PREFIX + "provenance"
# The gateway's decision as the server saw it (from the request headers),
# echoed in each result so the effect of the policy is observable.
META_GATEWAY = META_PREFIX + "gateway"

# Methods whose target is mirrored into the Mcp-Name header.
NAME_BEARING = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}

# JSON-RPC error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
HEADER_MISMATCH = -32020
UNSUPPORTED_PROTOCOL_VERSION = -32022

ERROR_HTTP_STATUS = {
    PARSE_ERROR: 400,
    INVALID_REQUEST: 400,
    INVALID_PARAMS: 400,
    HEADER_MISMATCH: 400,
    UNSUPPORTED_PROTOCOL_VERSION: 400,
    METHOD_NOT_FOUND: 404,
}


def error(rpc_id: Any, code: int, message: str, data: Any = None) -> dict:
    err: dict = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": err}


def result(rpc_id: Any, payload: dict) -> dict:
    return {"jsonrpc": "2.0", "id": rpc_id, "result": payload}


def tool_error(text: str, meta: dict | None = None) -> dict:
    """A tools/call result the model can read and act on (``isError: true``)."""
    out: dict = {
        "content": [{"type": "text", "text": text}],
        "isError": True,
        "resultType": "complete",
    }
    if meta:
        out["_meta"] = meta
    return out
