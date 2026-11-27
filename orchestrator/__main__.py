"""LangChain orchestrator: prompt -> OpenAI LLM -> MCP tools, all through the gateway.

    python -m orchestrator "Read my last email and post a summary on octo-org/roadmap issue 42"
    python -m orchestrator "..." --tags highly-confidential
    python -m orchestrator "And in Bergen?" --chat-id 5f0c...   # continue a chat

Both kinds of traffic go to Envoy (GATEWAY, default http://localhost:10000):

* LLM calls: the OpenAI client's base URL is the gateway, with
  ``Host: api.openai.com:443``. Envoy opens the TLS connection to OpenAI, so the
  policy sees the prompt and can allow, redact, or block it.
* Tool calls: MCP over Streamable HTTP with ``Host: <server>:<port>``.

Each run belongs to a tenant (``--tenant``), whose Cedar policies in the
control plane decide, and is one chat with an id (``--chat-id``, or a new
UUID). The gateway's policy engine keeps the chat's tags: the run's ``--tags``
(add-only) plus the classification of every tool result. MCP calls carry the
tenant and chat ids in ``params._meta``; LLM calls, which have no ``_meta``,
carry them in ``tenant-id`` and ``chat-id`` headers. Envoy strips them before
anything leaves the gateway.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path

import openai
from langchain.agents import create_agent
from langchain_core.messages import AIMessage, AIMessageChunk, ToolMessage
from langchain_openai import ChatOpenAI

from .mcp_tools import GatewayMcp

SERVERS = Path(__file__).with_name("mcp_servers.json")

SYSTEM_PROMPT = """You are a helpful assistant that uses tools to answer.
Only put into tool arguments what the tool needs to do its job; never include
other context from the conversation. If a tool result says a call was blocked
by gateway policy and allows a retry, call the tool again once with only the
minimum, non-confidential arguments. If it says not to retry, don't, and tell
the user what could not be done."""


def build_llm(args, chat_id: str) -> ChatOpenAI:
    headers = {"Host": args.llm_host, "tenant-id": args.tenant, "chat-id": chat_id}
    return ChatOpenAI(
        model=args.model,
        api_key=args.api_key,
        base_url=args.gateway.rstrip("/") + "/v1",
        default_headers=headers,
        use_responses_api=False,
        streaming=args.stream,
        max_retries=0,
        # Per-read timeout (httpx), so a long stream is fine as long as it keeps moving.
        timeout=300,
    )


def _print_step(update: dict, verbose: bool, streamed: bool) -> None:
    for node in update.values():
        for msg in (node or {}).get("messages", []):
            if isinstance(msg, AIMessage) and msg.tool_calls:
                for call in msg.tool_calls:
                    print(f"  llm  -> call {call['name']}({json.dumps(call['args'])})")
            elif isinstance(msg, AIMessage):
                # When streaming, the text was already printed token by token.
                print("\n" if streamed else f"\n{msg.content}\n")
            elif isinstance(msg, ToolMessage):
                text = str(msg.content)
                status = "BLOCKED" if text.startswith("ERROR:") else "ok"
                shown = text if verbose or status == "BLOCKED" else text[:160] + ("..." if len(text) > 160 else "")
                print(f"  tool <- {msg.name} [{status}] {shown}")


async def run(args) -> int:
    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    chat_id = args.chat_id or str(uuid.uuid4())
    servers = {n: s["url"] for n, s in json.loads(Path(args.servers).read_text())["mcpServers"].items()}
    log = (lambda m: print(f"  ..   {m}")) if args.verbose else (lambda m: None)
    confirm = lambda q: input(f"  ??   {q} [y/N] ").strip().lower() in ("y", "yes")

    print(f"  gateway={args.gateway}  llm={args.llm_host} ({args.model})  "
          f"tenant={args.tenant}  chat={chat_id}  tags={tags or '-'}")
    gateway = GatewayMcp(args.gateway, servers, args.tenant, chat_id, tags)
    tools = await gateway.load_tools(args.sanitize, log, confirm)
    print(f"  tools: {', '.join(t.name for t in tools)}")

    agent = create_agent(build_llm(args, chat_id), tools, system_prompt=SYSTEM_PROMPT)
    streaming_text = False
    try:
        async for mode, chunk in agent.astream(
            {"messages": [{"role": "user", "content": args.prompt}]},
            stream_mode=["updates", "messages"] if args.stream else ["updates"],
        ):
            if mode == "messages":
                token, _meta = chunk
                if isinstance(token, AIMessageChunk) and isinstance(token.content, str) and token.content:
                    if not streaming_text:
                        print("\n", end="")
                        streaming_text = True
                    print(token.content, end="", flush=True)
            else:
                _print_step(chunk, args.verbose, args.stream)
                streaming_text = False
    except openai.APIStatusError as err:
        # A policy block on the LLM call itself comes back as a 403 JSON body.
        print(f"  llm  <- HTTP {err.status_code}: {json.dumps(err.body)}")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("prompt")
    parser.add_argument("--tags", default="",
                        help="comma-separated tags to add to the chat (the gateway can't be told to remove them)")
    parser.add_argument("--tenant", default=os.environ.get("TENANT_ID", "demo"),
                        help="tenant whose policies apply (default: demo, or TENANT_ID)")
    parser.add_argument("--chat-id", default=os.environ.get("CHAT_ID"),
                        help="continue this chat, keeping the tags the gateway holds for it (default: new chat)")
    parser.add_argument("--sanitize", choices=("ask", "auto", "never"), default="ask",
                        help="when a tool call is blocked for sanitization: ask before the retry, "
                             "allow it, or refuse it (default: ask)")
    parser.add_argument("--gateway", default=os.environ.get("GATEWAY", "http://localhost:10000"))
    parser.add_argument("--llm-host", default=os.environ.get("LLM_HOST", "api.openai.com:443"),
                        help="upstream the gateway forwards LLM calls to (default: api.openai.com:443)")
    parser.add_argument("--model", default=os.environ.get("OPENAI_MODEL", "gpt-5-mini"))
    parser.add_argument("--servers", default=os.environ.get("MCP_SERVERS", SERVERS))
    parser.add_argument("--stream", action="store_true", help="stream the LLM's text token by token")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    args.api_key = os.environ.get("OPENAI_API_KEY")
    if not args.api_key:
        parser.error("OPENAI_API_KEY is not set")
    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
