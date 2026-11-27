"""Recognise MCP traffic at the gateway and answer it in MCP terms.

The policy decides from the JSON-RPC body (the tool name the server will
actually execute), not from the ``Mcp-Name`` header alone. When both are
present they must agree, the same rule conforming servers enforce.

Requests name their tenant (``w.META_TENANT_ID``) and conversation
(``w.META_CHAT_ID``) in ``params._meta`` and may add tags to the conversation
(``w.META_TAGS``); see ``policy.state``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Mapping

import mcpwire as w


@dataclass(frozen=True)
class McpMessage:
    method: str
    rpc_id: Any
    is_request: bool  # False for notifications (no id)
    tool: str | None  # tools/call target; None for other methods
    chat_id: str | None = None
    tags: frozenset[str] = frozenset()  # added to the chat by the caller
    tenant_id: str | None = None

    def header_mismatch(self, headers: Mapping[str, str]) -> str | None:
        method_header = headers.get(w.H_METHOD)
        if method_header is not None and method_header != self.method:
            return f"{w.H_METHOD} header does not match the request body's method"
        name_header = headers.get(w.H_NAME)
        if self.method == "tools/call" and name_header is not None and name_header != self.tool:
            return f"{w.H_NAME} header does not match the request body's 'name' parameter"
        return None


class Batch:
    """A JSON-RPC batch. Not part of MCP 2026-07-28; refused at the gateway so
    a call inside one can't slip past per-tool rules."""


def parse(body: bytes) -> McpMessage | Batch | None:
    """``None`` means "not MCP": the request is judged as a whole."""
    if not body:
        return None
    try:
        msg = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if isinstance(msg, list):
        return Batch() if any(isinstance(m, dict) and "jsonrpc" in m for m in msg) else None
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return None
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    tool = None
    if msg["method"] == "tools/call":
        name = params.get("name")
        # A call with no usable name is still a call: match it against "*" rules.
        tool = name if isinstance(name, str) else ""
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    chat_id = meta.get(w.META_CHAT_ID)
    tenant_id = meta.get(w.META_TENANT_ID)
    tags = meta.get(w.META_TAGS)
    return McpMessage(
        msg["method"],
        msg.get("id"),
        "id" in msg,
        tool,
        chat_id if isinstance(chat_id, str) and chat_id else None,
        frozenset(t.strip().lower() for t in tags if isinstance(t, str) and t.strip())
        if isinstance(tags, list) else frozenset(),
        tenant_id if isinstance(tenant_id, str) and tenant_id else None,
    )


def strip_chat_meta(body: bytes) -> bytes | None:
    """The body without the gateway's _meta keys, or ``None`` if it has none.

    The tenant id, chat id and tags are for the gateway; the tool never sees them.
    """
    try:
        msg = json.loads(body)
        meta = msg["params"]["_meta"]
    except (json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError):
        return None
    if not isinstance(meta, dict) or not (meta.keys() & set(w.GATEWAY_META_KEYS)):
        return None
    for key in w.GATEWAY_META_KEYS:
        meta.pop(key, None)
    return json.dumps(msg).encode()


def result_classification(body: bytes) -> str | None:
    """The classification a successful tools/call result declares in its provenance."""
    try:
        msg = json.loads(body)
        provenance = msg["result"]["_meta"][w.META_PROVENANCE]
    except (json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError):
        return None
    label = provenance.get("classification") if isinstance(provenance, dict) else None
    return label if isinstance(label, str) and label else None


def blocked_tool_result(rpc_id: Any, decision, retry: bool) -> dict:
    """A normal tools/call response with ``isError: true``.

    MCP reports tool-level failures this way so the model sees the reason and
    can correct itself, which is exactly what "sanitize and retry" needs.
    ``retry`` says whether the gateway will accept one redacted retry.
    """
    tags = list(decision.matched_tags)
    if retry:
        text = (
            f"Blocked by gateway policy '{decision.rule}': this conversation is tagged {tags}, "
            f"which may not be sent to tool '{decision.tool}' on '{decision.service}'. "
            "Remove the confidential content from the arguments and retry once; "
            "the gateway will redact that retry before forwarding it."
        )
    else:
        text = (
            f"Blocked by gateway policy '{decision.rule}': tool '{decision.tool}' on "
            f"'{decision.service}' may not be called with this request. Do not retry."
        )
    meta = {**policy_meta(decision), "retry": retry}
    return w.result(rpc_id, w.tool_error(text, {w.META_POLICY: meta}))


def blocked_error(rpc_id: Any, decision) -> dict:
    return w.error(
        rpc_id,
        w.POLICY_BLOCKED,
        f"Blocked by gateway policy '{decision.rule}'",
        policy_meta(decision),
    )


def policy_meta(decision) -> dict:
    return {
        "decision": decision.verdict.value,
        "service": decision.service,
        "tool": decision.tool,
        "rule": decision.rule,
        "matched_tags": list(decision.matched_tags),
    }
