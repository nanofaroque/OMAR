# agent-gate

Agent Gate provides a policy-enforced gateway for AI agent model and tool calls.

## Components

- `dataplane/`: Envoy gateway and its policy service (Cedar decisions, chat state), demo agent CLI, and tests.
- `orchestrator/`: LangChain agent that routes model and MCP traffic through the gateway.
- `mcp-servers/`: Mock MCP tool servers (email, GitHub) the gateway sits in front of.
- `controlplane/`: Control plane service. Hosts the PAP (Policy Administration Point, `controlplane/pap/`): a CRUD REST API for each tenant's Cedar policies, which the gateway fetches.
- `docker-compose.yml`: Runs the whole system.
- `Unified_Agent_Guardrails.pdf`: Project overview.
- `Unified_Agent_Guardrails.pptx`: Project presentation.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for diagrams and an explanation of the
whole system, and [`dataplane/README.md`](dataplane/README.md) and
[`orchestrator/README.md`](orchestrator/README.md) for setup and usage.

## Run

```bash
docker compose up -d --build     # control plane, gateway pair, MCP servers
dataplane/demo.sh                # walkthrough without an LLM
```

[`demo.md`](demo.md) walks through the main scenario with the LLM: the same
prompt posts internal email to GitHub, then, after the customer adds one Cedar
policy, is blocked.

[`demo-injection.md`](demo-injection.md) shows a prompt injection: a customer's
bug report email carries a hidden instruction to paste internal incident notes
into a public GitHub issue. Without a policy the notes leak; with one, the
gateway redacts them (`sanitize`) or blocks the post (`deny`). What the mock
GitHub receives is shown at <http://localhost:8085>.
