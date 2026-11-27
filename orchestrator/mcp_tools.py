"""MCP servers -> LangChain tools, every request through the gateway.

Uses the official MCP Python SDK (protocol 2026-07-28). Each server is named
by its real URL in mcp_servers.json; the SDK actually connects to the gateway
with the server's authority in the ``Host`` header, so Envoy routes it and the
policy sees it.

No policy headers: every request names its tenant and conversation in
``params._meta`` (``dev.guardrails/tenantId``, ``dev.guardrails/chatId``),
along with the run's starting tags (``dev.guardrails/tags``). The tenant's
Cedar policies (from the control plane) decide. The gateway keeps the chat's tags itself, adding the
classification of every tool result, and strips both keys before the request
reaches the tool. Tags can only be added, never removed.

A gateway ``sanitize`` block comes back as a tool error. If the gateway allows
it, the tool tells the LLM it may call once more with minimal arguments; that
retry is cut down to the tool's declared input schema, and the gateway redacts
it before forwarding.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable
from urllib.parse import urlsplit

import httpx2
from langchain_core.tools import StructuredTool
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

# _meta keys set by the gateway and the tool servers (dataplane/mcpwire).
POLICY_META = "dev.guardrails/policy"
PROVENANCE_META = "dev.guardrails/provenance"
TENANT_ID_META = "dev.guardrails/tenantId"
CHAT_ID_META = "dev.guardrails/chatId"
TAGS_META = "dev.guardrails/tags"
PROTOCOL_VERSION = "2026-07-28"


@dataclass
class GatewayMcp:
    gateway: str
    servers: dict[str, str]  # name -> real MCP URL
    tenant_id: str
    chat_id: str
    tags: list[str]  # added to the chat on every request; the gateway never drops them

    @property
    def meta(self) -> dict[str, Any]:
        meta: dict[str, Any] = {TENANT_ID_META: self.tenant_id, CHAT_ID_META: self.chat_id}
        if self.tags:
            meta[TAGS_META] = self.tags
        return meta

    @asynccontextmanager
    async def connect(self, server: str, mode: str = PROTOCOL_VERSION) -> AsyncIterator[Client]:
        """A short-lived SDK client. MCP 2026-07-28 is stateless, so a connection
        per call costs nothing extra once the version is pinned, and each one
        lives entirely inside the task that uses it."""
        url = urlsplit(self.servers[server])
        async with httpx2.AsyncClient(headers={"host": url.netloc}, timeout=30) as http:
            transport = streamable_http_client(self.gateway.rstrip("/") + (url.path or "/mcp"), http_client=http)
            async with Client(transport, mode=mode) as client:
                yield client

    async def load_tools(self, sanitize: str, log: Callable[[str], None],
                         confirm: Callable[[str], bool]) -> list[StructuredTool]:
        tools = []
        for server in self.servers:
            # "auto": probe server/discover once to confirm the server speaks 2026-07-28.
            # Listing with our _meta also opens the chat at the gateway with the
            # starting tags, before the first LLM call.
            async with self.connect(server, mode="auto") as client:
                listed = (await client.list_tools(meta=self.meta)).tools
            for tool in listed:
                tools.append(self._wrap(server, tool, sanitize, log, confirm))
                log(f"tool {tool.name} from {server}")
        return tools

    def _wrap(self, server: str, tool: Any, sanitize: str,
              log: Callable[[str], None], confirm: Callable[[str], bool]) -> StructuredTool:
        schema = tool.input_schema or {"type": "object", "properties": {}}
        declared = set(schema.get("properties", {}))
        pending: dict[str, list[str]] = {}  # blocked tags awaiting one sanitized retry

        async def call(**arguments: Any) -> str:
            if "blocked" in pending:
                blocked = pending.pop("blocked")
                dropped = sorted(set(arguments) - declared)
                arguments = {k: v for k, v in arguments.items() if k in declared}
                log(f"sanitized retry of {tool.name}: dropped args {dropped or '-'}; "
                    "the gateway redacts it before forwarding")
                if sanitize == "ask" and not confirm(
                    f"Send {tool.name}{json.dumps(arguments)} to {server} from a chat tagged {blocked}?"
                ):
                    return "ERROR: the user declined to send this call. Do not retry it."

            async with self.connect(server) as client:
                result = await client.call_tool(tool.name, arguments, meta=self.meta)
            text = "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")
            policy = (result.meta or {}).get(POLICY_META)

            provenance = (result.meta or {}).get(PROVENANCE_META)
            if provenance:
                log(f"provenance of {tool.name}: {json.dumps(provenance)}")
            if not result.is_error:
                return json.dumps(result.structured_content) if result.structured_content else text
            if policy and policy.get("decision") == "sanitize" and policy.get("retry") and sanitize != "never":
                pending["blocked"] = policy.get("matched_tags", [])
                return (
                    f"ERROR: {text}\nYou may call {tool.name} once more with only the minimum, "
                    "non-confidential arguments the tool needs."
                )
            return f"ERROR: {text}"

        return StructuredTool(
            name=tool.name,
            description=tool.description or tool.title or tool.name,
            args_schema=schema,
            coroutine=call,
        )
