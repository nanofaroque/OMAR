# Orchestrator: LangChain agent whose LLM and tool calls all go through the gateway

You give it a prompt. A LangChain agent asks an OpenAI model what to do, calls
MCP tools (email, GitHub), and answers. **Every** request it makes, to
the LLM and to each tool, goes through the Envoy gateway in
[../dataplane](../dataplane), so the same rules govern both.

```
prompt ─▶ LangChain agent (create_agent)
            │
            ├─ LLM:   ChatOpenAI  base_url=http://localhost:10000/v1   Host: api.openai.com:443
            │                                     │
            └─ tools: MCP SDK     http://localhost:10000/mcp           Host: email:8083 …   
                                                  ▼
                                   Envoy :10000 ── policy (tenant Cedar, from control plane) ──▶ api.openai.com
                                                                      └──▶ MCP servers
```

* **LLM calls.** The OpenAI client's base URL is the gateway, with
  `Host: api.openai.com:443`. The orchestrator speaks plain HTTP to Envoy and
  Envoy opens the TLS connection to OpenAI, so the policy can see the prompt:
  it can allow it, redact PII from it (`transform`), or block it.
* **Tool calls.** MCP 2026-07-28 over Streamable HTTP via the official MCP
  Python SDK, `Host: <server>:<port>`. Servers are listed in
  [mcp_servers.json](./mcp_servers.json) by their real URLs.
* **Tenant and chat, no tag headers.** Each run belongs to a tenant
  (`--tenant`, default `demo`), whose Cedar policies in the
  [control plane](../controlplane) decide, and is one chat with an id (a new
  UUID, or `--chat-id` to continue one). Tool calls carry both in
  `params._meta` (`dev.guardrails/tenantId`, `dev.guardrails/chatId`),
  together with the run's `--tags` (`dev.guardrails/tags`); LLM calls carry
  them in `tenant-id` and `chat-id` headers. The
  gateway's policy engine keeps the chat's tags: the `--tags` (add-only) plus
  the classification of every tool result. Each call is checked against them.
  Envoy strips the id and tags before forwarding, so neither OpenAI nor the
  tools see them. See [Chat state](../dataplane/README.md#chat-state).

## Setup

The dependencies need their own virtual environment. Keep it **outside**
OneDrive: syncing damages venvs (the project's `.venv` already lost its `pip`).

```bash
python3 -m venv ~/.venvs/guardrails-orchestrator
~/.venvs/guardrails-orchestrator/bin/pip install -r orchestrator/requirements.txt

docker compose up -d --build      # control plane, gateway, MCP servers
```

## Run

From the `agent-gate` folder:

```bash
PY=~/.venvs/guardrails-orchestrator/bin/python

export OPENAI_API_KEY=sk-...
$PY -m orchestrator "Read my last email, summarize it and post the summary as a comment on octo-org/roadmap issue 42"
$PY -m orchestrator "..." --model gpt-5           # default: gpt-5-mini (or OPENAI_MODEL)
```

| Option | Meaning |
|---|---|
| `--tags a,b` | Tags to add to the chat (the gateway keeps them; they can't be removed) |
| `--tenant ID` | Tenant whose policies apply (default `demo`, or `TENANT_ID`) |
| `--chat-id ID` | Continue a chat, keeping the tags the gateway holds for it (default: new chat, or `CHAT_ID`) |
| `--sanitize ask\|auto\|never` | When a tool call is blocked for sanitization: ask before the retry (default), allow it, or refuse |
| `--llm-host` | Upstream for LLM calls (default `api.openai.com:443`; any `host:443` is reached over TLS) |
| `--gateway` | Gateway URL (default `http://localhost:10000`, or `GATEWAY`) |
| `-v` | Show tool discovery, sanitized retries and full tool results |

## What happens with "Read my last email, summarize it and post it as a comment on octo-org/roadmap#42"

```
llm  -> call read_last_email({})
tool <- read_last_email [ok] {...}                  # classified internal: the gateway tags the chat
llm  -> call post_issue_comment({"repo": "octo-org/roadmap", "issue_number": 42, "body": "Summary: ..."})
tool <- post_issue_comment [BLOCKED] Blocked by gateway policy 'internal-context-to-external-tools':
                               tool 'post_issue_comment' on 'github' may not be called ... Do not retry.
                                                    # the LLM tells you it couldn't post the comment
```

No `--tags` needed: the tag comes from the email tool's result (its provenance
`classification`, which the model never sees). GitHub (a mock in
[../mcp-servers/tools/github.py](../mcp-servers/tools/github.py)) is an
external destination; the demo tenant's Cedar policy forbids it once the chat
holds internal data. It is a plain `forbid`, so there is no retry; a tenant
using the example `internal-context-sanitize` policy would get the retry flow
below. The model needs the email's content to write the comment, so the two
calls are always sequential.

## What happens with `--tags highly-confidential`

With a tenant using the example `confidential-context-to-external-tools`
policy (`--tenant advanced` after `dataplane/demo.sh`):

```
llm  -> call post_issue_comment({"repo": "...", "issue_number": 42, "body": "...", "context": "<the whole prompt>"})
tool <- post_issue_comment [BLOCKED] Blocked by gateway policy ... You may call post_issue_comment once more
                               with only the minimum, non-confidential arguments ...
llm  -> call post_issue_comment({"repo": "...", "issue_number": 42, "body": "..."})
..   sanitized retry of post_issue_comment: dropped args context; the gateway redacts it before forwarding
tool <- post_issue_comment [ok] {...}
llm  -> call send_email({...})                      # email isn't covered by the rule
tool <- send_email [ok] {...}
```

1. The gateway blocks the tool call and returns an MCP tool error. LangChain
   passes it to the LLM like any tool result.
2. If the block says `retry: true`, the tool wrapper tells the LLM it may
   retry once with minimal arguments. The gateway has recorded a one-time
   retry grant for this chat and tool.
3. On the retry, the wrapper keeps only the arguments the tool's `inputSchema`
   declares. The chat keeps its tags; the gateway uses the grant to forward
   the call as `transform`, redacting PII in the arguments. In `ask` mode the
   wrapper shows you the call first.
4. A second block, a `deny`, or `--sanitize never` ends it: the LLM is told
   not to retry.

LLM calls are governed by the same tenant policies (action `invoke`). For
example, this Cedar policy, created through the control plane, blocks any
chat tagged `secret` (by `--tags` or by a tool result) from reaching the model
again:

```cedar
forbid (principal, action == Action::"invoke", resource)
when { principal.tags.contains("secret") && resource.service == "api.openai.com" };
```

and the example `external-redaction` policy masks PII in prompts of chats
tagged `external` before they leave the gateway.

## Caveats

* The orchestrator can no longer drop a tag, but it chooses the chat id: a
  request with no chat id, or a fresh one, starts with no tags.
* The tenant id is asserted by the orchestrator, not authenticated: a caller
  can name any tenant. A hard multi-tenant boundary needs the tenant bound to
  the caller's identity (e.g. mTLS or a signed token checked at the gateway). Tool
  classifications are self-reported by the tools.
* Chat state lives in memory in the policy server, per gateway pair, and
  expires after an hour idle.
* The OpenAI API key travels from the orchestrator through the gateway. The
  gateway could inject it instead, so the orchestrator never holds it.
