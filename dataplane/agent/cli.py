"""Demo agent: an MCP client whose every request goes through the gateway.

    python3 -m agent.cli tools
    python3 -m agent.cli call read_last_email --chat-id demo-1
    python3 -m agent.cli call send_email '{"to":"ana@corp.com","subject":"Q3"}' --trace
    python3 -m agent.cli call post_issue_comment '{"repo":"octo-org/roadmap","issue_number":42,"body":"hi"}' --chat-id demo-1

The agent reads its MCP servers from mcp_servers.json, discovers their tools
(server/discover + tools/list), and calls the server that owns the tool. Each
invocation is a new chat (in --tenant, default demo) unless --chat-id names one; the gateway keeps the
chat's tags (--tags, plus the classification of each tool result). When the
gateway blocks a call it answers with a normal tool result marked ``isError``
plus the policy decision in ``_meta``. On ``sanitize`` with a retry allowed,
the agent keeps only the arguments the tool's inputSchema declares, redacts
PII, and retries once (after asking, unless --sanitize=auto); the gateway
redacts that retry too.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import mcpwire as w
from policy.detectors import scan

from .mcp_client import McpClient, McpError

CONFIG = Path(__file__).with_name("mcp_servers.json")


def load_clients(gateway: str, trace: bool, tenant: str, chat_id: str | None = None) -> list[McpClient]:
    servers = json.loads(Path(os.environ.get("MCP_SERVERS", CONFIG)).read_text())["mcpServers"]
    return [McpClient(name, spec["url"], gateway, trace, chat_id, tenant) for name, spec in servers.items()]


def discover(clients: list[McpClient], tags: list[str]) -> dict[str, tuple[McpClient, dict]]:
    """tool name -> (owning server, tool definition)."""
    catalog: dict[str, tuple[McpClient, dict]] = {}
    for client in clients:
        try:
            client.request("server/discover", tags=tags)
            tools = client.request("tools/list", tags=tags)["tools"]
        except (McpError, OSError) as exc:
            print(f"  ! {client.name}: {exc}", file=sys.stderr)
            continue
        for tool in tools:
            if tool["name"] in catalog:
                print(f"  ! {tool['name']} on {client.name} shadowed by {catalog[tool['name']][0].name}",
                      file=sys.stderr)
                continue
            catalog[tool["name"]] = (client, tool)
    return catalog


def sanitize(tool: dict, arguments: dict) -> dict:
    """Keep only what the tool's inputSchema declares, then redact PII in it."""
    declared = tool.get("inputSchema", {}).get("properties")
    kept = {k: v for k, v in arguments.items() if declared is None or k in declared}
    return json.loads(scan(json.dumps(kept)).redacted)


def _show(result: dict) -> None:
    status = "ERROR" if result.get("isError") else "ok"
    print(f"  <- tool result ({status})")
    for block in result.get("content", []):
        if block.get("type") == "text":
            print("     " + block["text"].replace("\n", "\n     "))
    meta = result.get("_meta", {})
    for key in (w.META_POLICY, w.META_PROVENANCE, w.META_GATEWAY):
        if key in meta:
            print(f"     _meta[{key}] = {json.dumps(meta[key])}")


def cmd_tools(args) -> int:
    catalog = discover(load_clients(args.gateway, args.trace, args.tenant), [])
    for name, (client, tool) in sorted(catalog.items()):
        props = ", ".join(
            f"{p}{'*' if p in tool['inputSchema'].get('required', []) else ''}"
            for p in tool["inputSchema"].get("properties", {})
        )
        print(f"  {name:<14} [{client.name}]  ({props})  {tool.get('description', '')}")
    return 0 if catalog else 1


def cmd_call(args) -> int:
    arguments = json.loads(args.arguments)
    if not isinstance(arguments, dict):
        raise SystemExit("arguments must be a JSON object")
    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    chat_id = args.chat_id or str(uuid.uuid4())

    catalog = discover(load_clients(args.gateway, args.trace, args.tenant, chat_id), tags)
    if args.tool not in catalog:
        raise SystemExit(f"unknown tool {args.tool!r}; available: {', '.join(sorted(catalog)) or '-'}")
    client, tool = catalog[args.tool]

    print(f"  -> tools/call {args.tool} on {client.name}  tenant={args.tenant}  chat={chat_id}  tags+={tags or '-'}  "
          f"arguments={json.dumps(arguments)}")
    result = client.call_tool(args.tool, arguments, tags)
    _show(result)

    policy = result.get("_meta", {}).get(w.META_POLICY)
    if not result.get("isError"):
        return 0
    if not policy or policy.get("decision") != "sanitize" or not policy.get("retry") or args.sanitize == "never":
        return 1

    clean = sanitize(tool, arguments)
    print(f"\n  sanitized arguments: {json.dumps(clean)}")
    if args.sanitize == "ask" and input("  send sanitized call? [y/N] ").strip().lower() not in ("y", "yes"):
        print("  aborted")
        return 1

    print(f"\n  -> tools/call {args.tool} on {client.name}  chat={chat_id}  arguments={json.dumps(clean)}")
    result = client.call_tool(args.tool, clean)
    _show(result)
    return 1 if result.get("isError") else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gateway", default=os.environ.get("GATEWAY", "http://localhost:10000"))
    parser.add_argument("--trace", action="store_true", help="print every JSON-RPC message on the wire")
    parser.add_argument("--tenant", default=os.environ.get("TENANT_ID", "demo"),
                        help="tenant whose policies apply (default: demo, or TENANT_ID)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("tools", help="discover tools on every configured MCP server").set_defaults(func=cmd_tools)

    call = sub.add_parser("call", help="call a tool through the gateway")
    call.add_argument("tool")
    call.add_argument("arguments", nargs="?", default="{}", help="JSON object")
    call.add_argument("--tags", default="", help="comma-separated tags to add to the chat")
    call.add_argument("--chat-id", default=None, help="chat to continue (default: a new one)")
    call.add_argument("--sanitize", choices=("ask", "auto", "never"), default="ask",
                      help="what to do when the gateway asks for sanitization (default: ask)")
    call.set_defaults(func=cmd_call)

    # Allow --trace/--gateway after the subcommand too.
    for p in (call,):
        p.add_argument("--trace", action="store_true", default=argparse.SUPPRESS)
        p.add_argument("--gateway", default=argparse.SUPPRESS)
        p.add_argument("--tenant", default=argparse.SUPPRESS)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except McpError as exc:
        print(f"  <- protocol error: {exc}  data={json.dumps(exc.data)}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
