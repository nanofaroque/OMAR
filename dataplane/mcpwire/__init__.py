"""MCP wire-format constants and JSON-RPC helpers (protocol 2026-07-28).

Shared by the gateway policy and the demo agent so both agree on header
names, envelope keys, and error codes. Values match the official MCP SDK
(``mcp_types``). The mock tool servers in ``mcp-servers/`` keep their own
copy of the subset they need (``tools/protocol.py``), as third-party servers
would.

In 2026-07-28 every request is a self-contained POST: no ``initialize``
handshake and no session. The protocol version and client capabilities ride
in ``params._meta``, and the method and tool name are mirrored into HTTP
headers so intermediaries can route without parsing the body. Servers must
reject a request whose headers disagree with its body.
"""

from __future__ import annotations

from typing import Any

PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_VERSIONS = (PROTOCOL_VERSION,)

# HTTP headers (lowercase).
H_PROTOCOL_VERSION = "mcp-protocol-version"
H_METHOD = "mcp-method"
H_NAME = "mcp-name"

# params._meta / result._meta keys.
META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
# Ours. The spec's key format is ``[prefix/]name`` with a reverse-DNS prefix;
# prefixes whose second label is ``modelcontextprotocol`` or ``mcp`` are
# reserved for MCP itself.
META_PREFIX = "dev.guardrails/"
# What the gateway decided, attached to results for observability.
META_GATEWAY = META_PREFIX + "gateway"
META_POLICY = META_PREFIX + "policy"
# Where a tool result came from (server, tool, origin, label, hash).
META_PROVENANCE = META_PREFIX + "provenance"
# Request params._meta: the tenant whose policies apply, the conversation this
# call belongs to, and tags the caller adds to it. The gateway keeps each
# chat's tags and strips these keys before the request reaches the tool.
META_TENANT_ID = META_PREFIX + "tenantId"
META_CHAT_ID = META_PREFIX + "chatId"
META_TAGS = META_PREFIX + "tags"
GATEWAY_META_KEYS = (META_TENANT_ID, META_CHAT_ID, META_TAGS)

# Non-MCP requests (LLM calls) carry no _meta, so they use headers instead.
H_TENANT_ID = "tenant-id"
H_CHAT_ID = "chat-id"

# Methods whose target is mirrored into the Mcp-Name header.
NAME_BEARING = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}

# JSON-RPC error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
HEADER_MISMATCH = -32020
UNSUPPORTED_PROTOCOL_VERSION = -32022
# Implementation-defined server error: the gateway refused the request.
POLICY_BLOCKED = -32050

ERROR_HTTP_STATUS = {
    PARSE_ERROR: 400,
    INVALID_REQUEST: 400,
    INVALID_PARAMS: 400,
    HEADER_MISMATCH: 400,
    UNSUPPORTED_PROTOCOL_VERSION: 400,
    METHOD_NOT_FOUND: 404,
    POLICY_BLOCKED: 403,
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
