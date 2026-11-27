# Agent Gate architecture

Agent Gate puts one policy-enforcing gateway between an AI agent and
everything it talks to: the LLM and the MCP tools. The agent never reaches a
model or a tool directly. Every request passes through Envoy, which asks a
co-located policy engine what to do. The policy engine evaluates the
request's **tenant's Cedar policies**, which it reads from the **control
plane**, against:

* **where** the request is going (the target service, from the `Host` header),
* **what** it invokes (the MCP tool name, from the JSON-RPC body),
* **what the conversation has already seen** (the chat's tags, kept by the
  gateway and grown from the classification of every tool result).

## System overview

```mermaid
flowchart LR
    user([User prompt])
    admin([Admin])

    subgraph orch["orchestrator/ (LangChain agent)"]
        agent["create_agent loop"]
        llmc["ChatOpenAI client<br/>headers: tenant-id, chat-id"]
        mcpc["MCP SDK client<br/>_meta: tenantId, chatId, tags"]
        agent --> llmc
        agent --> mcpc
    end

    subgraph cp["controlplane/ :8090"]
        api["PAP: policy API<br/>create, list, get, delete"]
        db[("SQLite<br/>tenant -> Cedar policies")]
        api --- db
    end

    subgraph pair["dataplane/ gateway pair (one network namespace)"]
        direction TB
        envoy["Envoy :10000<br/>1. ext_authz<br/>2. ext_proc<br/>3. dynamic forward proxy"]
        subgraph policy["policy engine 127.0.0.1:50051"]
            authz["ext_authz service<br/>Cedar decision"]
            proc["ext_proc service<br/>strip _meta, redact,<br/>tag chat from results"]
            pstore[("PolicyStore<br/>tenant -> Cedar set<br/>cached, ETag refresh")]
            chats[("ChatStore<br/>tenant/chat -> tags,<br/>retry grants")]
            authz --- pstore
            authz --- chats
            proc --- chats
        end
        envoy <-->|gRPC| authz
        envoy <-->|gRPC| proc
    end

    subgraph tools["MCP tool servers (Streamable HTTP, MCP 2026-07-28)"]
        email["email:8083<br/>send_email, read_last_email, read_inbox<br/>internal"]
        github["github:8084 (mock)<br/>post_issue_comment, create_issue<br/>external destination"]
    end

    openai["api.openai.com:443"]

    user --> agent
    admin -->|"REST: Cedar policies per tenant"| api
    pstore -->|"GET /v1/tenants/{t}/policies<br/>on cache miss; revalidate at most every 5 s"| api
    llmc -->|"HTTP, Host: api.openai.com:443"| envoy
    mcpc -->|"HTTP, Host: server:port"| envoy
    envoy -->|"TLS originated by Envoy"| openai
    envoy -->|HTTP| email
    envoy -->|HTTP| github
```

| Component | Where | Role |
|---|---|---|
| Orchestrator | [`orchestrator/`](orchestrator) | LangChain agent. Sends LLM calls and MCP tool calls to the gateway, never directly. Each run belongs to a tenant (`--tenant`) and is one chat (`--chat-id` continues one). |
| Control plane | [`controlplane/`](controlplane) | The service that manages the gateways. Today it hosts the PAP; config push and decision telemetry are planned modules beside it. |
| PAP | [`controlplane/pap/`](controlplane/pap) | Policy Administration Point, a module of the control plane. CRUD REST API storing each tenant's Cedar policies in SQLite. Validates every policy against the gateway's Cedar schema on create. Seeds the `demo` tenant. |
| Envoy | [`dataplane/envoy.yaml`](dataplane/envoy.yaml) | Single entry point on `:10000`. Runs ext_authz, then ext_proc, then forwards to whatever the `Host` header names. No per-service config. |
| Policy engine | [`dataplane/policy/`](dataplane/policy) | gRPC sidecar on loopback. ext_authz evaluates Cedar; ext_proc rewrites requests and reads responses. |
| Policy store | [`dataplane/policy/decision.py`](dataplane/policy/decision.py) | Fetches each tenant's policies from the control plane on first use, caches them, re-checks every 5 s with an ETag; keeps the last good set if the control plane fails. |
| Chat store | [`dataplane/policy/state.py`](dataplane/policy/state.py) | `tenant/chatId -> {tags, retry grants}`, in memory, idle TTL and LRU cap. |
| MCP tool servers | [`mcp-servers/`](mcp-servers) | Mock third-party MCP 2026-07-28 servers (email, GitHub), separate from the gateway, with their own image. Every result carries provenance, including a `classification`. |
| Demo agent | [`dataplane/agent/`](dataplane/agent) | Stdlib MCP client and CLI for exercising the gateway without an LLM. |

In policy-architecture terms, the control plane hosts the **PAP** (where
policies are administered), the policy engine is the **PDP** (decides), and
Envoy is the **PEP** (enforces).

## Policies: Cedar per tenant

A tenant has many policies; each is one Cedar statement stored in the control
plane. Every request through the gateway becomes one Cedar authorization
request:

| Cedar | Bound to |
|---|---|
| `principal` (`Chat`) | The conversation; `principal.tags` is the chat's tag set. |
| `action` | `call_tool` (MCP `tools/call`), `discover` (other MCP messages), `invoke` (non-MCP, e.g. LLM calls). |
| `resource` (`Target`) | `resource.service` (host without port) and `resource.tool` (MCP tool name). |

Cedar answers permit or deny; a `@verdict` annotation on each policy picks the
gateway verdict:

| Effect | `@verdict` | Gateway verdict | Precedence |
|---|---|---|---|
| `permit` | `allow` (default) | Forward unchanged | lowest |
| `permit` | `transform` | Redact PII, then forward | beats `allow` |
| `forbid` | `sanitize` | Block; one redacted retry allowed | any forbid beats any permit |
| `forbid` | `deny` (default) | Block; don't retry | beats `sanitize` |

Cedar denies anything no permit matches, so each tenant needs a baseline
`permit (principal, action, resource);`. The `demo` tenant ships with the
simple case, two policies:

```cedar
permit (principal, action, resource);                          // baseline

forbid (principal, action == Action::"call_tool", resource)    // internal-context-to-external-tools
when { principal.tags.contains("internal") && ["github"].contains(resource.service) };
```

So after a tool result tags the chat `internal`, Cedar evaluates a GitHub
comment as:

```
principal = Chat{tags: ["internal"]}
action    = Action::"call_tool"
resource  = Target{service: "github", tool: "post_issue_comment"}
-> Deny, determined by internal-context-to-external-tools
```

and the policy server logs exactly that line for every request. Optional
policies using `sanitize` and `transform` are in
[`controlplane/pap/examples/`](controlplane/pap/examples).

Not up to tenants:

* **Gateway hosts** (`localhost`, `127.*`, `envoy`, `policy`, `controlplane`,
  ...) are always denied, so no tenant can aim the forward proxy at the
  gateway or the control plane.
* **No tenant**: only discovery is allowed; calls and LLM requests are denied.
* **Unknown tenant, or one with no policies**: denied (Cedar's default).
* **Control plane down**: the last good policy set stays in force; a tenant
  never loaded is denied.

### How the policy server gets a tenant's policies

Policies are loaded on demand, inside the authorization check, by
`PolicyStore.current(tenantId)`:

1. Envoy sends the request to the policy server (ext_authz). The tenant id is
   in `params._meta["dev.guardrails/tenantId"]` (or the `tenant-id` header).
2. **Not in memory:** the policy server calls the control plane
   (`GET /v1/tenants/{tenantId}/policies`), compiles the result into a Cedar
   `PolicySet`, and caches it. This happens synchronously, before the decision.
   Concurrent first requests for one tenant share a single fetch.
3. **In memory:** the cached set is used with no network call. At most every
   `POLICY_REFRESH_SECONDS` (default 5) it is revalidated with `If-None-Match`;
   the control plane answers `304` if nothing changed.
4. The request is evaluated with `cedarpy.is_authorized` against that set.

The log shows the order: `loaded 2 policy(ies) for tenant demo`, then
`cedar tenant=demo ... -> Allow by ['baseline']`. Up to 1000 tenants are
cached (least recently used evicted). If the control plane can't be reached,
a cached tenant keeps its last good set and an uncached tenant is denied.

## The chat: how context is tracked

The orchestrator gives each conversation a **chat id**. The gateway, not the
agent, owns that chat's tags, scoped to the tenant:

```
chats["<tenantId>/<chatId>"] = {
  "tags":   {"internal", ...},              # only ever grows
  "grants": {("github", "post_issue_comment")}   # one-time sanitize retries
}
```

Tags enter a chat in two ways:

1. **From tool results (primary).** Each tool declares a `classification`
   (`public`, `internal`, `confidential`, `highly-confidential`) in
   `result._meta["dev.guardrails/provenance"]`. As the response passes back
   through Envoy, ext_proc adds that classification to the chat. The label is
   metadata for the gateway: the orchestrator gives the model only
   `structuredContent`, so the demo email reads as an ordinary message and the
   model has no reason to hold back. The gateway alone enforces the policy.
2. **From the caller (add-only).** A request may add tags in
   `params._meta["dev.guardrails/tags"]` (the orchestrator's `--tags`). There
   is no way to remove one; a `tags` header is ignored.

How the tenant and chat ids travel:

| Traffic | Carries them in | Stripped before upstream |
|---|---|---|
| MCP (`server/discover`, `tools/list`, `tools/call`) | `params._meta["dev.guardrails/tenantId"]`, `["dev.guardrails/chatId"]` | Yes, by ext_proc (body rewrite) |
| LLM (OpenAI chat completions) | `tenant-id`, `chat-id` headers (no `_meta` exists) | Yes, by Envoy route config |

## Request lifecycle

Example prompt: **"Read my last email, summarize it and post it as a comment
on octo-org/roadmap#42"**, tenant `demo`.

```mermaid
sequenceDiagram
    autonumber
    participant O as Orchestrator
    participant E as Envoy
    participant A as ext_authz
    participant C as Control plane
    participant P as ext_proc
    participant S as ChatStore
    participant M as email:8083
    participant G as github:8084

    Note over O: tenant=demo, chatId=c1
    O->>E: tools/call read_last_email, _meta tenantId=demo, chatId=c1
    E->>A: Check(host=email, body)
    A->>C: demo not in memory: GET /v1/tenants/demo/policies
    C-->>A: 2 Cedar policies
    A->>S: tags(demo/c1)
    S-->>A: none
    Note over A: Cedar: baseline permits
    A-->>E: ALLOW
    E->>P: request body
    P-->>E: body without gateway _meta
    E->>M: tools/call read_last_email
    M-->>E: result, provenance.classification=internal
    E->>P: response body
    P->>S: add_tags(demo/c1, internal)
    E-->>O: email result

    O->>E: tools/call post_issue_comment(summary), _meta tenantId=demo, chatId=c1
    E->>A: Check(host=github, body)
    A->>S: tags(demo/c1)
    S-->>A: internal
    Note over A: Cedar: Chat{tags: [internal]}, call_tool, Target{github, post_issue_comment}<br/>-> Deny by internal-context-to-external-tools
    A-->>E: deny with MCP tool error (HTTP 200, isError, retry=false)
    E-->>O: Blocked by gateway policy 'internal-context-to-external-tools' ... Do not retry.
    Note over G: never contacted
```

The chat stays tagged `internal`, so every later GitHub call in `c1` is
denied too. A new chat starts empty. (With the example
`@verdict("sanitize")` policy instead, the gateway would allow one retry and
redact it.)

## Inside the gateway

```mermaid
flowchart TD
    req["Incoming request"] --> parse{"JSON-RPC body?"}
    parse -->|batch| r400["400: batches refused"]
    parse -->|"headers disagree with body"| r400b["400: header mismatch"]
    parse -->|MCP message| mcp["action = call_tool or discover<br/>tenant, chat, added tags from _meta"]
    parse -->|"not MCP, e.g. LLM"| raw["action = invoke<br/>tenant, chat from headers"]
    mcp --> add["ChatStore.add_tags(added tags)"]
    add --> guard
    raw --> guard{"gateway host?"}
    guard -->|yes| blk2
    guard -->|no| tenant["PolicyStore.current(tenant)<br/>cached Cedar set from control plane"]
    tenant --> eval["Cedar is_authorized<br/>principal Chat(tags), action, resource Target(service, tool)"]
    eval --> v{"@verdict of deciding policies"}
    v -->|allow| fwd["forward"]
    v -->|transform| redact["ext_proc redacts PII<br/>then forward"]
    v -->|sanitize| grant{"retry grant for<br/>chat, service, tool?"}
    grant -->|"yes: consume"| redact
    grant -->|"no: create one if chat known"| blk["MCP tool error<br/>isError, retry=true/false"]
    v -->|deny| blk2["MCP tool error or JSON-RPC error,<br/>or 403 for non-MCP"]
    fwd --> resp["Response from upstream"]
    redact --> resp
    resp --> tag["ext_proc: tools/call result?<br/>add provenance classification to chat"]
    tag --> back["Back to caller"]
```

Blocked results name the deciding policy and the chat tags it mentions, e.g.
`"rule": "internal-context-to-external-tools", "matched_tags": ["internal"]`.

## Envoy filter chain

| Order | Filter | Sees | Does |
|---|---|---|---|
| 1 | `ext_authz` | `Host`, `tenant-id`, `chat-id`, `mcp-method`, `mcp-name` headers and the body (up to 1 MiB) | Decides. Blocked calls are answered by the gateway, never reaching upstream. Fails closed. |
| 2 | `ext_proc` | Request headers and body; tool response body | Strips gateway `_meta`, redacts on `transform`, tags the chat from tool results. Fails closed. LLM routes skip response buffering so streaming is preserved. |
| 3 | `dynamic_forward_proxy` | `Host` | Resolves the upstream. `*:443` gets Envoy-originated TLS (SNI and SAN checked); anything else is plain HTTP. |

Route-level hygiene: `tenant-id` and `chat-id` are removed from every
upstream request, `x-sensitivity-*` from LLM requests, and `x-envoy-*`
everywhere.

## Deployment

```mermaid
flowchart LR
    subgraph host["docker compose (repo root)"]
        cp2["controlplane<br/>:8090 published"]
        vol[("volume: controlplane-data<br/>SQLite")]
        subgraph netns["shared network namespace"]
            envoy2["envoy<br/>:10000 public, :9901 admin"]
            policy2["policy<br/>127.0.0.1:50051"]
        end
        e2["email (mcp-servers image)"]
        g2["github (mcp-servers image)"]
    end
    orch2["orchestrator<br/>(host Python venv)"] --> envoy2
    admin2["admin (curl)"] --> cp2
    envoy2 --> e2 & g2
    policy2 -->|"poll policies"| cp2
    cp2 --- vol
```

* One Compose file at the repo root starts everything; each part builds
  from its own folder (`controlplane/`, `dataplane/`, `mcp-servers/`).
* Envoy and the policy engine run as a **pair**: two containers sharing one
  network namespace (`network_mode: "service:envoy"`, a pod in Kubernetes
  terms).
  * **Inbound, closed.** The policy server listens on `127.0.0.1:50051` only
    and publishes no port, so only Envoy can reach it.
  * **Outbound, open.** It calls the control plane directly at
    `http://controlplane:8090` (`CONTROLPLANE_URL`), resolved by Docker DNS on
    the Compose network. This does not go through Envoy's proxy.
  * Only Envoy's ports (`:10000`, admin `:9901`) are published from the pair.
* The control plane is its own service with a SQLite volume, seeded with the
  `demo` tenant on first start. Every gateway pair reads from it. Compose
  publishes `:8090` for the admin API; drop that mapping, or set
  `CONTROLPLANE_TOKEN`, to keep it internal. Agents can't reach it through the
  gateway either way.
* Images build offline from vendored wheels, including `cedarpy`.
* Adding a tool server needs no Envoy change: run it where Envoy can resolve
  it, list it in `mcp_servers.json`, and optionally write policies for it.

## Trust boundaries and limits

* **The tenant id is asserted, not authenticated.** The orchestrator names its
  tenant; nothing yet binds that to the caller's identity. A hard
  multi-tenant boundary needs mTLS or a signed token checked at the gateway.
* **Tags can't be dropped by the agent**, but they are only as good as their
  sources: classifications are self-reported by tools, and a request with no
  chat id (or a fresh one) starts with no tags.
* **The control plane API** is open on the local network unless
  `CONTROLPLANE_TOKEN` is set. It is not reachable through the gateway.
* **Parallel tool calls are checked independently.** If the model requests
  two tools in one turn, both are checked against the chat's tags at that
  moment, before either result has tagged the chat. A call made alongside
  `read_last_email` is allowed even though a call made after it would be
  denied. Its arguments can't contain the email, which the model hadn't seen
  yet. Holding a chat's calls until earlier results are tagged would close
  this, at the cost of running a chat's tool calls one at a time.
* **Redaction is pattern-based.** It catches PII and private IPs, not
  confidential prose; the sanitized retry relies on the model sending only
  minimal arguments.
* **State is in memory per gateway pair.** Chats are lost on restart and
  expire after `CHAT_TTL_SECONDS` (default 3600). Multiple pairs need sticky
  routing by chat id or a shared store behind the same `ChatStore` interface.
  Policy changes reach each pair within `POLICY_REFRESH_SECONDS` (default 5).
* **Fail closed.** If the policy engine is unreachable, Envoy denies. If the
  control plane is unreachable, the last good policies apply; a tenant never
  loaded is denied.

## Code map

| Path | What it holds |
|---|---|
| [`orchestrator/__main__.py`](orchestrator/__main__.py) | CLI, tenant and chat ids, LLM client through the gateway |
| [`orchestrator/mcp_tools.py`](orchestrator/mcp_tools.py) | MCP SDK tools wrapped for LangChain, `_meta` injection, sanitized retry |
| [`controlplane/server.py`](controlplane/server.py) | Control plane HTTP server: health, auth, each module's routes |
| [`controlplane/pap/api.py`](controlplane/pap/api.py) | PAP routes: create, list, get, delete policies |
| [`controlplane/pap/store.py`](controlplane/pap/store.py) | SQLite storage, validation, seeding, ETags |
| [`controlplane/pap/cedar.py`](controlplane/pap/cedar.py) | The gateway's Cedar schema and policy validation |
| [`controlplane/pap/seed/demo/`](controlplane/pap/seed/demo) | The demo tenant's Cedar policies |
| [`dataplane/envoy.yaml`](dataplane/envoy.yaml) | Listener, filter chain, routes, clusters |
| [`dataplane/policy/server.py`](dataplane/policy/server.py) | ext_authz and ext_proc gRPC services |
| [`dataplane/policy/decision.py`](dataplane/policy/decision.py) | Cedar evaluation, verdict mapping, control-plane-backed `PolicyStore` |
| [`dataplane/policy/state.py`](dataplane/policy/state.py) | `ChatStore`: per-chat tags and retry grants |
| [`dataplane/policy/mcp.py`](dataplane/policy/mcp.py) | MCP parsing, `_meta` stripping, classification reading, blocked responses |
| [`dataplane/policy/detectors.py`](dataplane/policy/detectors.py) | PII detection and redaction |
| [`dataplane/mcpwire/`](dataplane/mcpwire/__init__.py) | Shared MCP constants and `_meta` keys |
| [`mcp-servers/tools/`](mcp-servers/tools) | MCP server base, protocol constants, and the email and mock GitHub tools |
| [`dataplane/tests/`](dataplane/tests), [`controlplane/tests/`](controlplane/tests), [`mcp-servers/tests/`](mcp-servers/tests) | Unit, API, MCP conformance, and opt-in end-to-end tests |
