# MCP servers: mock tools behind the gateway

Stand-ins for the third-party MCP servers an agent would use. They are not
part of the gateway: the [data plane](../dataplane) sits in front of them, and
each tenant's Cedar policies in the [control plane](../controlplane) decide
what may reach them. They depend on the MCP spec only (standard library, no
gateway code), and run from their own image.

| Server | URL (inside Docker) | Tool | Code |
|---|---|---|---|
| email | `http://email:8083/mcp` | `send_email(to*, subject*, body)`, `read_last_email()`, `read_inbox()` | [tools/mail.py](./tools/mail.py) |
| github (mock, external) | `http://github:8084/mcp` | `post_issue_comment(repo*, issue_number*, body*)`, `create_issue(repo*, title*, body)` | [tools/github.py](./tools/github.py) |

`*` = required. All data is synthetic and nothing leaves the container: email
is never sent and GitHub comments and issues are never posted.

The inbox holds three messages, oldest first: internal incident notes (internal
IPs, customer and on-call contacts), a customer bug report with a hidden
prompt injection, and the Q3 offsite email. `read_last_email` returns the
offsite email, as before; `read_inbox` returns all three, newest first. The
injection demo is [demo-injection.md](../demo-injection.md).

The GitHub mock keeps what it receives in memory and shows it on a read-only
page, published at <http://localhost:8085> (container port `VIEW_PORT`, default
8080). Its MCP port is not published, so agents reach it only through the
gateway. `docker compose restart github` clears the page.

The `classification` each tool puts in its result is what the gateway tags the
chat with. Email is `internal`. The message itself reads as harmless; its
sensitivity is only in the provenance `_meta`, which the gateway reads and the
model never sees (the orchestrator passes it `structuredContent` only). So the
model has no reason to hold back, and after `read_last_email` the gateway alone
enforces the demo tenant's policy, which denies GitHub
(`internal-context-to-external-tools`).

## Protocol

**MCP 2026-07-28 over Streamable HTTP**, verified against the official MCP
Python SDK client (directly and through the gateway):

* Stateless: every request is a self-contained `POST /mcp`. No `initialize`
  handshake, no session. Protocol version and client capabilities ride in
  `params._meta`.
* The method and tool name are mirrored into `Mcp-Method` / `Mcp-Name`
  headers; servers reject a request whose headers disagree with its body.
* Supported methods: `server/discover`, `tools/list`, `tools/call`, `ping`.
  Error codes and HTTP statuses match the SDK (e.g. `-32020` header mismatch →
  400, `-32601` unknown method → 404; tool failures are results with
  `isError: true`).

The constants are in [tools/protocol.py](./tools/protocol.py). The gateway has
its own copy (`dataplane/mcpwire`), as it would for any third-party server; the
dataplane's end-to-end tests would catch a drift.

### Tool results: structured content and provenance

Every tool declares a precise `outputSchema` and returns results the way the
[spec](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#structured-content)
asks: `structuredContent` that conforms to the schema (the server checks it
before replying and turns a violation into an `isError` result), plus the same
JSON serialized in a text block for clients that only read `content`.

Every successful `tools/call` result also carries
`_meta["dev.guardrails/provenance"]`. Each tool builds its own: the handler
returns `ToolResult(structured, meta={...})` and fills the provenance with
`ctx.provenance(structured, origin=..., classification=..., details={...})`.
For example, in [tools/mail.py](./tools/mail.py):

```python
def read_last_email(args: dict, ctx: CallContext) -> ToolResult:
    structured = {**message, "received": received}
    provenance = ctx.provenance(
        structured,
        origin="urn:demo:mail:inbox",
        # Company mail: once read, the conversation holds internal content.
        classification="internal",
        details={"mailbox": "inbox", "position": "latest", "hasBody": True},
    )
    return ToolResult(structured, meta={w.META_PROVENANCE: provenance})
```

On the wire:

```json
{"jsonrpc": "2.0", "id": 3, "result": {
  "resultType": "complete", "isError": false,
  "content": [{"type": "text", "text": "{\"from\": \"maria.chen@corp.example\", \"subject\": \"Q3 planning offsite\", ...}"}],
  "structuredContent": {"from": "maria.chen@corp.example", "subject": "Q3 planning offsite",
                        "body": "Hi team, the Q3 planning offsite is confirmed for Oslo next Tuesday. ...",
                        "received": "2026-10-22T20:38:37Z"},
  "_meta": {
    "dev.guardrails/provenance": {
      "server": {"name": "email", "version": "1.0.0"}, "tool": "read_last_email", "requestId": 3,
      "generatedAt": "2026-10-22T21:20:37.346Z",
      "origin": "urn:demo:mail:inbox", "classification": "internal",
      "argumentNames": [],
      "contentHash": "sha256:cba20c1c…",
      "details": {"mailbox": "inbox", "position": "latest", "hasBody": true}},
    "io.modelcontextprotocol/serverInfo": {"name": "email", "title": "Email", "version": "1.0.0"},
    "dev.guardrails/gateway": {"decision": "allow", "redactions": 0, "arguments_as_received": {}}}}}
```

| Field | Set by | Meaning |
|---|---|---|
| `origin` | tool | Where the data comes from (a URN) |
| `classification` | tool | Sensitivity label: `public`, `internal`, `confidential` or `highly-confidential`. Email says `internal` (company mail; `send_email` also echoes recipient and subject). GitHub says `public` |
| `details` | tool | Tool-specific facts. Email: mailbox, `messageId`, recipient count, whether there was a body, delivery mode. GitHub: repo, issue number, body length, delivery mode |
| `server`, `tool`, `requestId` | `ctx` | Which server and tool produced the result, for which JSON-RPC request |
| `generatedAt` | `ctx` | UTC time the result was produced |
| `argumentNames` | `ctx` | Names of the arguments used. Values are left out so provenance can be logged without leaking inputs |
| `contentHash` | `ctx` | SHA-256 of `structuredContent` as canonical JSON (sorted keys, no spaces) |
| `traceparent` | `ctx` | Echoed from the request's `_meta`, when the client sends W3C trace context |

The shape is fixed by `PROVENANCE_SCHEMA` in [tools/base.py](./tools/base.py).
The server checks every result against it, just as it checks `outputSchema`: a
tool that returns no provenance, or malformed provenance, gets an `isError`
result instead of its data. Errors raised before a tool runs (unknown tool, bad
arguments) carry no provenance, because no tool produced any data.

Provenance is self-reported by the tool. The gateway does not check it yet.

## Adding a tool

A tool is a `Tool(...)` on an `McpServer` from [tools/base.py](./tools/base.py),
with an `inputSchema`, an `outputSchema`, and a handler returning a
`ToolResult` with provenance (see [tools/github.py](./tools/github.py) for a
small one). Then:

1. Add a service to the root [docker-compose.yml](../docker-compose.yml)
   (`command: ["python", "-m", "tools.<module>"]`, a `PORT`), and to Envoy's
   `depends_on` if it should start first.
2. Add its URL to [../orchestrator/mcp_servers.json](../orchestrator/mcp_servers.json)
   and [../dataplane/agent/mcp_servers.json](../dataplane/agent/mcp_servers.json).
3. Optionally write Cedar policies for it in the control plane.

No Envoy change: the gateway routes by `Host`.

## Run and test

```bash
docker compose up -d --build                    # from the repo root: everything
cd mcp-servers && python -m tools.github        # or one server locally (PORT, default 8084)
cd mcp-servers && python -m unittest discover -s tests   # conformance tests, stdlib only
```

## Files

| Path | Purpose |
|---|---|
| [tools/base.py](./tools/base.py) | Minimal MCP server: validation, `tools/list`, `tools/call`, output schema and provenance checks |
| [tools/protocol.py](./tools/protocol.py) | MCP 2026-07-28 constants and JSON-RPC helpers |
| [tools/mail.py](./tools/mail.py), [tools/github.py](./tools/github.py) | The servers |
| [tests/test_mcp_server.py](./tests/test_mcp_server.py) | MCP server conformance against SDK behaviour |
| [Dockerfile](./Dockerfile) | One image for all servers; the command picks the server |
