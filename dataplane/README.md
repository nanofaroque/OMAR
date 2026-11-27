# Data plane: tag-aware gateway for agents' LLM and MCP traffic

An agent calls an LLM and MCP tools (email, GitHub, ...) through one
Envoy gateway. The LangChain orchestrator that uses it is in
[../orchestrator](../orchestrator). Each request names its conversation (chat
id); the policy server **keeps the tags for each chat itself**, adding the
classification of every tool result, so the caller sends no tag headers and
can't clear a tag. Envoy asks the co-located policy server what to do, and it
answers from the request tenant's **Cedar policies**, which it reads from the
[control plane](../controlplane), so adding a tool server or changing a policy
never requires an Envoy change.

| Verdict | What happens to a `tools/call` |
|---|---|
| **allow** | Forwarded unchanged. |
| **transform** | Gateway redacts PII in the arguments, then forwards. |
| **sanitize** | Answered by the gateway with an MCP tool error (`isError: true`) telling the caller to clean up and retry once; that retry is forwarded with its arguments redacted. |
| **deny** | Same shape, but the message says not to retry. |

## Architecture

```
agent (MCP client) ──▶ Envoy :10000       Host: <server>:<port>
                         │                POST /mcp  (JSON-RPC, MCP 2026-07-28, chat id in params._meta)
   ┌─ gateway pair ──────┼───────────────────────────────────────────────┐
   │                     ├─ 1. ext_authz ─┐ rules(service, tool, chat tags)│
   │                     │                ├─▶ policy 127.0.0.1:50051       │◀── control plane :8090
   │                     ├─ 2. ext_proc  ─┘ strip _meta, redact when       │    (tenant Cedar policies)
   │                     │                  transform; tag chat from result│    chats: id -> {tags}
   └─────────────────────┼───────────────────────────────────────────────┘
                         └─ 3. dynamic forward proxy ──▶ email:8083 | github:8084 | <new>
                                                       └──▶ api.openai.com:443 (TLS by Envoy)
```

* **LLM calls use the same gateway.** A `Host` ending in `:443` is forwarded
  over TLS that Envoy originates (SNI and certificate checked against the
  system CA bundle); any other `Host` is plain HTTP. Callers always speak plain
  HTTP to Envoy, so the policy sees LLM prompts too. LLM responses stream
  through unbuffered; tool responses are buffered so ext_proc can read their
  provenance. LLM routes have no total timeout, only a 300 s idle timeout, so
  long streamed answers aren't cut off; tool routes have a 10 s timeout.
* **Gateway-only data never leaves.** The `dev.guardrails/chatId` and
  `dev.guardrails/tags` `_meta` keys are removed from MCP requests, the
  `chat-id` header from every upstream request, `x-sensitivity-*` from LLM
  requests, and `x-envoy-*` everywhere.

* **Envoy is service-agnostic.** The upstream is resolved from the `Host`
  header, so there are no per-server clusters or routes in
  [envoy.yaml](./envoy.yaml).
* **Envoy and the policy server run as a pair** sharing one network namespace
  (a pod, in Kubernetes terms). The policy server listens on `127.0.0.1` only;
  only Envoy's `:10000` and admin `:9901` are published. Scale by running more
  pairs.
* **Policies apply live.** A change in the control plane reaches the gateway
  within `POLICY_REFRESH_SECONDS`; if the control plane is down, the last good
  policies stay in force.

## MCP

Tool servers speak **MCP 2026-07-28 over Streamable HTTP**, verified against
the official MCP Python SDK client (directly and through the gateway):

* Stateless: every request is a self-contained `POST /mcp`. No `initialize`
  handshake, no session. Protocol version and client capabilities ride in
  `params._meta`.
* The method and tool name are mirrored into `Mcp-Method` / `Mcp-Name`
  headers; servers reject a request whose headers disagree with its body.
* Supported methods: `server/discover`, `tools/list`, `tools/call`, `ping`.
  Error codes and HTTP statuses match the SDK (e.g. `-32020` header mismatch →
  400, `-32601` unknown method → 404; tool failures are results with
  `isError: true`).

The demo's tool servers (email and a mock GitHub) live in
[../mcp-servers](../mcp-servers/README.md), separate from the gateway.

### How the gateway applies policy to MCP

ext_authz receives the request body (up to 1 MiB) and reads the JSON-RPC
method, tool name and id from it. The policy decides on the **body's** tool
name, the one the server will actually execute; if an `Mcp-Name` header is
present and disagrees, the gateway rejects with `-32020`.

| Message | Rules that apply | When blocked |
|---|---|---|
| `tools/call` | all rules, matched on service **and** tool | HTTP 200, `result.isError: true`, same `id`, decision in `result._meta["dev.guardrails/policy"]` |
| `server/discover`, `tools/list`, notifications | service-wide `deny` only (they carry no tool arguments) | HTTP 403, JSON-RPC error `-32050` with the decision in `error.data` |
| JSON-RPC batch | — | HTTP 400 `-32600` (batches aren't MCP 2026-07-28; refusing them stops a call hiding inside one) |
| Non-MCP request (e.g. an LLM call) | all rules, tool `""` | HTTP 403, JSON body |

A blocked call is returned as a tool result rather than an HTTP error because
that is how MCP reports tool-level failures: the model sees the text and can
correct itself, which is what "sanitize and retry" needs. A blocked call looks
like:

```json
{"jsonrpc": "2.0", "id": 3, "result": {
  "content": [{"type": "text", "text": "Blocked by gateway policy 'confidential-context-to-external-tools': this conversation is tagged ['highly-confidential'], which may not be sent to tool 'post_issue_comment' on 'github'. Remove the confidential content from the arguments and retry once; the gateway will redact that retry before forwarding it."}],
  "isError": true, "resultType": "complete",
  "_meta": {"dev.guardrails/policy": {"decision": "sanitize", "service": "github", "tool": "post_issue_comment",
                                  "rule": "confidential-context-to-external-tools", "matched_tags": ["highly-confidential"],
                                  "retry": true}}}}
```

`retry` is `false` when the gateway will not accept a retry: a `deny`, or a
`sanitize` for a request with no chat id.

## Chat state

The policy server keeps one entry per conversation, scoped to its tenant:

```
chats["<tenantId>/<chatId>"] = {"tags": {"internal", "highly-confidential"}, "retry grants": {(service, tool)}}
```

* **Chat id.** MCP requests carry it in `params._meta["dev.guardrails/chatId"]`.
  Non-MCP requests (LLM calls) have no `_meta`, so they use a `chat-id` header.
  A request without a chat id or tenant is judged with no tags. The same chat
  id in two tenants is two separate chats.
* **Tags from tool results.** As a `tools/call` response passes back through
  Envoy, ext_proc reads `_meta["dev.guardrails/provenance"].classification`
  and adds it to the chat's tags. Every later request in the chat, to a tool
  or to the LLM, is judged against the accumulated set.
* **Tags from the caller (add-only).** A request may add tags in
  `params._meta["dev.guardrails/tags"]` (a list), e.g. the orchestrator's
  starting `--tags`. Nothing removes a tag; a `tags` header is ignored.
* **Example.** "Read my last email, summarize it and paste it into a GitHub
  comment": `read_last_email` returns a result classified `internal`, so the
  chat is tagged `internal`; the `post_issue_comment` call that follows matches
  the demo tenant's `internal-context-to-external-tools` Cedar `forbid` and is
  denied.
* **Sanitize retry.** A `sanitize` block grants the chat one retry of that
  tool. The retry is forwarded as `transform`, so ext_proc redacts PII in its
  arguments; the tags stay, so the call after that is blocked again.
* **Lifetime.** In memory, per gateway pair. Idle chats expire after
  `CHAT_TTL_SECONDS` (default 3600); at most `CHAT_MAX` (default 10000) are
  kept, least recently used dropped first. With several gateway pairs behind a
  load balancer, a chat must stick to one pair, or the store must move to
  something shared (e.g. Redis) behind the same `ChatStore` interface.

Successful results carry `_meta["dev.guardrails/gateway"]` with the gateway's
decision, the redaction count, and the arguments the server actually received,
so the effect of the policy is observable from the client.

### Tool results: provenance

Every tool result carries `_meta["dev.guardrails/provenance"]`, including a
`classification`; ext_proc tags the chat with it. The format is described in
[../mcp-servers](../mcp-servers/README.md#tool-results-structured-content-and-provenance).

Our `_meta` keys follow the spec's
[key format](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#_meta):
a reverse-DNS prefix, `dev.guardrails/`, then a name. The prefix is one
constant, `META_PREFIX` in [mcpwire/\_\_init\_\_.py](./mcpwire/__init__.py);
change it to a domain you own. Keys under `io.modelcontextprotocol/` (such as
`serverInfo`) are the spec's own.

## Policies (Cedar, from the control plane)

Policies are per tenant, written in Cedar, and managed through the
[control plane](../controlplane) API; there is no local rules file.
Every request names its tenant (`params._meta["dev.guardrails/tenantId"]` for
MCP, a `tenant-id` header for LLM calls), and the policy server evaluates that
tenant's policies:

* **Fetch and cache.** A tenant's policies are fetched on first use and
  re-checked at most every `POLICY_REFRESH_SECONDS` (default 5) with
  `If-None-Match`. Up to 1000 tenants are cached.
* **Fail closed.** If the control plane is unreachable or returns something
  unusable, the last good policy set stays in force; a tenant never loaded is
  denied (`policy-unavailable`). A tenant with no policies is denied too, since
  Cedar denies by default (`no-permit`).
* **No tenant.** A request without a tenant (or with a malformed one) may only
  discover (`server/discover`, `tools/list`); everything else is denied
  (`no-tenant`, `invalid-tenant`). MCP clients probe servers before calling,
  and discovery carries no chat data.
* **Built-in guard.** Requests to the gateway's own hosts (`localhost`,
  `127.*`, `0.0.0.0`, `::1`, `envoy`, `policy`, `controlplane`, empty) are
  denied before any tenant policy runs (`gateway-internal-hosts`).

Each request is one Cedar request: principal `Chat` with `tags`; action
`call_tool` (MCP `tools/call`), `discover` (other MCP messages) or `invoke`
(non-MCP, e.g. LLM); resource `Target` with `service` and `tool`. A policy's
`@verdict` annotation picks the gateway verdict: permits are `allow` or
`transform`, forbids are `deny` or `sanitize`; a forbid beats any permit and
`deny` beats `sanitize`. The blocked result names the deciding policy and the
chat tags it mentions. Full guide and examples: [control plane
README](../controlplane/README.md#writing-policies).

The `demo` tenant's policies (seeded from
[../controlplane/pap/seed/demo](../controlplane/pap/seed/demo)) are the simple case:

```cedar
permit (principal, action, resource);                          // baseline

forbid (principal, action == Action::"call_tool", resource)    // internal-context-to-external-tools
when { principal.tags.contains("internal") && ["github"].contains(resource.service) };
```

Every evaluation is logged with the Cedar request and answer:

```
cedar tenant=demo principal=Chat{tags: ["internal"]} action=Action::"call_tool" resource=Target{service: "github", tool: "post_issue_comment"} -> Deny by ['internal-context-to-external-tools']
```

Policies that use `sanitize` and `transform` are in
[../controlplane/pap/examples](../controlplane/pap/examples); `demo.sh` loads them
into an `advanced` tenant.

## Agent CLI

[agent/cli.py](./agent/cli.py) is an MCP client. Its servers are configured in
[agent/mcp_servers.json](./agent/mcp_servers.json) by their real URLs; every
request is sent to the gateway with the server's authority in `Host`.

```bash
python3 -m agent.cli tools                                   # discover all tools
python3 -m agent.cli call read_last_email --chat-id demo-1             # tags chat demo-1 internal
python3 -m agent.cli call post_issue_comment '{"repo":"octo-org/roadmap","issue_number":42,"body":"hi"}' \
  --chat-id demo-1                                                     # continue the chat: denied
python3 -m agent.cli call send_email '{"to":"ana@corp.com","subject":"Q3"}' --tags highly-confidential
python3 -m agent.cli --trace call read_last_email                     # show JSON-RPC on the wire
```

Each invocation is a new chat unless `--chat-id` names one; `--tags` adds tags
to it. When a call comes back with `decision: sanitize` and `retry: true`, the
agent keeps only the arguments the tool's `inputSchema` declares, redacts PII
in them, and retries once; the gateway redacts that retry as well.
`--sanitize ask` (default) prompts first, `auto` retries without asking,
`never` stops.

**Trust note:** tags can no longer be dropped by the caller, but they are only
as good as their sources. A tool's classification is self-reported in its
provenance, and a caller that omits the chat id is judged with no tags at all;
pair this with a rule (or authentication) that requires a chat id where it
matters. The sanitized retry is redacted by pattern (PII, private IPs), which
does not catch confidential prose.

## Adding an MCP server

1. Run it anywhere Envoy can resolve by name (e.g. add it to the root
   [docker-compose.yml](../docker-compose.yml)). A new mock tool is a
   `Tool(...)` on an `McpServer` in [../mcp-servers](../mcp-servers/README.md#adding-a-tool).
2. Add it to [agent/mcp_servers.json](./agent/mcp_servers.json).
3. Optionally write Cedar policies for it in the control plane.

No Envoy change or restart. Unknown servers get whatever tenants' policies
say (the demo tenant's baseline permits them).

## Redaction (transform)

`ext_authz` publishes its verdict on `x-sensitivity-decision`, and `ext_proc`
only acts when that header says `transform`. Masking keeps a traceable suffix
where safe, e.g. `123-45-6789` → `[REDACTED:pii.ssn:6789]`, `ana@corp.com` →
`[REDACTED:pii.email@corp.com]`. Only PII and private IPs are redactable;
secrets and classified markers are not removed. Use synthetic data only.

## Run it

From the repo root (the Compose file there starts the control plane, the
gateway pair and the tool servers):

```bash
docker compose up -d --build
dataplane/demo.sh
```

Tests: unit tests need no running stack; the gateway tests run when `GATEWAY`
is set. From `dataplane/`:

```bash
python -m unittest discover -s tests                                  # unit only
GATEWAY=http://localhost:10000 python -m unittest discover -s tests   # + end-to-end
```

Envoy admin is on `:9901`; `curl -XPOST localhost:9901/logging?ext_proc=debug`
turns on filter-level tracing.

### Offline image build

The image installs from wheels vendored into `vendor/` so it builds on networks
that intercept TLS to PyPI. Refresh them after changing `requirements.txt`:

```bash
./scripts/vendor-wheels.sh                      # arm64
PLATFORM=manylinux2014_x86_64 ./scripts/vendor-wheels.sh   # intel/amd
```

The demo MCP client uses only the standard library, so it needs no wheels.
The tool servers have their own image ([../mcp-servers](../mcp-servers)).

## Implementation notes

Behaviours that are easy to get wrong and are worth preserving:

* **ext_authz can answer with HTTP 200.** A blocked `tools/call` is a
  `denied_response` whose status is 200 and whose body is a JSON-RPC result;
  Envoy sends it as-is without contacting the upstream.
* **The forward proxy caches DNS.** A restarted container gets a new IP, and
  with Envoy's 60 s default refresh, calls to it return 503 until the cache
  catches up. `dns_refresh_rate: 5s` keeps that window short.
* **`ext_proc` header mutations must use `HeaderValue.raw_value`, not
  `value`.** Using `value` is silently accepted by Envoy and delivers the header
  upstream with an *empty* value. `ext_authz` is the opposite — it reads `value`.
  Hence the two helpers `_header` and `_proc_header`.
* **Redaction changes the body length.** The processor sets `content-length` to
  the new length. Removing the header instead makes Envoy fall back to chunked
  encoding, which a simple upstream may not read.
* **Sensitive data in the URL cannot be fixed by a body mutation.** The query
  string is redacted by rewriting `:path` in the header phase, which requires
  `mutation_rules.allow_all_routing: true` plus `clear_route_cache`.

Both filters are configured `failure_mode_allow: false`, so if the policy server
is unreachable Envoy **fails closed** and denies the request.

## Files

| Path | Purpose |
|---|---|
| [envoy.yaml](./envoy.yaml) | Listener, both filters, dynamic forward proxy; no per-server config |
| [mcpwire/](./mcpwire/__init__.py) | MCP 2026-07-28 constants and JSON-RPC helpers shared by the policy server and the agent |
| [policy/decision.py](./policy/decision.py) | Cedar evaluation (tenant, service, tool, chat tags) and the control-plane-backed `PolicyStore` |
| [policy/mcp.py](./policy/mcp.py) | Recognise MCP messages; build MCP-shaped blocked responses |
| [policy/server.py](./policy/server.py) | `ext_authz` + `ext_proc` gRPC services |
| [policy/state.py](./policy/state.py) | Per-chat state: (tenant, chat id) -> tags and sanitize-retry grants |
| [policy/detectors.py](./policy/detectors.py) | Sensitivity scanning, masking, query redaction |
| [agent/](./agent) | MCP client, CLI, and `mcp_servers.json` |
| [demo.sh](./demo.sh) | End-to-end walkthrough |
| [tests/test_policy.py](./tests/test_policy.py) | Cedar decisions, control-plane fetch and caching, chat state, ext_authz Check (MCP and non-MCP), ext_proc tagging, agent sanitizer, detectors |
| [tests/test_gateway.py](./tests/test_gateway.py) | Opt-in end-to-end tests through Envoy: MCP servers and the OpenAI route |
