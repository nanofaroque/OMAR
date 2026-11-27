# Control plane

The service that manages the gateways in [`../dataplane`](../dataplane).
It is built from modules that share one HTTP server (`server.py`):

| Module | Role | Status |
|---|---|---|
| [`pap/`](./pap) | **PAP** (Policy Administration Point): each tenant's guardrail policies, written in [Cedar](https://www.cedarpolicy.com), with a CRUD API. The gateway's policy server (the PDP) fetches them. | Built |
| config push | Notify gateways of changes instead of them polling | Planned |
| telemetry | Collect the gateways' decision logs | Planned |

A tenant has any number of policies; each policy is one Cedar statement.

```
admin ──▶ control plane :8090 (PAP) ──(GET list, ETag, every 5 s)──▶ policy server ──▶ Envoy
                 SQLite (/data/controlplane.db)                       (per-tenant cache)
```

* **Validated on write.** A policy must parse, be exactly one static Cedar
  policy, match the gateway's schema, and carry a sensible `@verdict`.
  Mistakes like `principal.tag` (for `tags`) are rejected with Cedar's error.
* **Picked up live.** The policy server re-checks a tenant's policies at most
  every `POLICY_REFRESH_SECONDS` (default 5) using `If-None-Match`, so a
  create or delete takes effect within seconds, with no restart.
* **Fail closed.** If the control plane is unreachable, the gateway keeps each
  tenant's last good policy set; a tenant it has never loaded is denied.

## PAP API

| Method | Path | Does |
|---|---|---|
| `POST` | `/v1/tenants/{tenantId}/policies` | Create. Body `{"name", "cedar", "description"?}`. `201` with the policy; `400` invalid; `409` name taken in this tenant. |
| `GET` | `/v1/tenants/{tenantId}/policies` | List the tenant's policies. Sends an `ETag`; `If-None-Match` gets `304`. A tenant with none returns an empty list. |
| `GET` | `/v1/tenants/{tenantId}/policies/{policyId}` | Details of one policy, or `404`. |
| `DELETE` | `/v1/tenants/{tenantId}/policies/{policyId}` | Delete. `204`, or `404`. |
| `GET` | `/healthz` | Liveness. |

A policy:

```json
{
  "id": "pol-2cb7e6e9d383",
  "tenantId": "acme",
  "name": "no-github",
  "description": "acme never posts to GitHub",
  "effect": "forbid",
  "verdict": "deny",
  "cedar": "forbid (principal, action, resource) when { resource.service == \"github\" };",
  "createdAt": "2026-10-18T20:48:44Z"
}
```

`tenantId` and `name` are 1-64 / 1-128 characters of letters, digits, `.`,
`_`, `-`. Names are unique within a tenant. `effect` and `verdict` are derived
from the Cedar text.

If `CONTROLPLANE_TOKEN` is set, every `/v1` request needs
`Authorization: Bearer <token>`, and the policy server must be given the same
token. Docker Compose leaves it unset for the local demo.

## Writing policies

Each request through the gateway is evaluated as one Cedar request (see
[`pap/cedar.py`](./pap/cedar.py) for the schema):

| Cedar | Meaning |
|---|---|
| `principal` (`Chat`) | The conversation. `principal.tags` is the set of tags the gateway holds for it (from tool results' classification, plus tags the caller added). |
| `action == Action::"call_tool"` | An MCP `tools/call`. |
| `action == Action::"discover"` | Any other MCP message (`server/discover`, `tools/list`, ...). |
| `action == Action::"invoke"` | A non-MCP request, e.g. an LLM call. |
| `resource` (`Target`) | `resource.service`: the target host without port (`github`, `api.openai.com`). `resource.tool`: the MCP tool name (empty unless `call_tool`). |

Cedar answers permit or deny. The gateway has four verdicts, chosen with a
`@verdict` annotation:

| Effect | `@verdict` | Gateway does |
|---|---|---|
| `permit` | `allow` (default) | Forward unchanged. |
| `permit` | `transform` | Forward with PII redacted. Wins over plain permits. |
| `forbid` | `deny` (default) | Block; the model is told not to retry. Wins over `sanitize`. |
| `forbid` | `sanitize` | Block, allowing one retry, which the gateway redacts. |

Any matching `forbid` beats every `permit` (Cedar's rule). Cedar denies
anything no `permit` matches, so a tenant needs a baseline permit:

```cedar
permit (principal, action, resource);
```

Examples:

```cedar
// Internal data must not reach external tools; allow one redacted retry.
@verdict("sanitize")
forbid (principal, action in [Action::"call_tool", Action::"invoke"], resource)
when { principal.tags.contains("internal") && ["github"].contains(resource.service) };

// Never send highly-confidential chats to the LLM.
forbid (principal, action == Action::"invoke", resource)
when { principal.tags.contains("highly-confidential") && resource.service == "api.openai.com" };

// A chat tagged secret may not send email.
forbid (principal, action == Action::"call_tool", resource)
when { principal.tags.contains("secret") && resource.service == "email" && resource.tool like "send_*" };
```

Requests to the gateway's own hosts (`localhost`, `envoy`, `policy`,
`controlplane`, ...) are always denied by the policy server, whatever a tenant
permits.

## Try it

```bash
docker compose up -d --build     # from the repo root; starts the control plane too
CP=http://localhost:8090/v1/tenants/acme/policies

curl -s -X POST $CP -H 'content-type: application/json' \
  -d '{"name":"baseline","cedar":"permit (principal, action, resource);"}'
curl -s -X POST $CP -H 'content-type: application/json' \
  -d '{"name":"no-github","cedar":"forbid (principal, action, resource) when { resource.service == \"github\" };"}'
curl -s $CP                                          # list
curl -s $CP/<policyId>                               # details
curl -s -X DELETE $CP/<policyId>                     # delete

cd dataplane && python3 -m agent.cli --tenant acme call post_issue_comment \
  '{"repo":"octo-org/roadmap","issue_number":42,"body":"hi"}'   # blocked by no-github
```

## Seeding

On start, `SEED_DIR` (Compose: [`pap/seed/`](./pap/seed)) is loaded as
`<tenantId>/<name>.cedar`, for tenants that have no policies yet. Leading `//`
lines become the description. The `demo` tenant ships with the simple case:

```cedar
// baseline: allow everything that no other policy restricts. Cedar denies by default.
permit (principal, action, resource);

// internal-context-to-external-tools: a chat whose context contains internal
// data (e.g. after reading email) may not post to external services such as GitHub.
forbid (principal, action == Action::"call_tool", resource)
when {
  principal.tags.contains("internal") &&
  ["github"].contains(resource.service)
};
```

The policy server logs every evaluation, e.g. after `read_last_email`:

```
cedar tenant=demo principal=Chat{tags: ["internal"]} action=Action::"call_tool"
  resource=Target{service: "github", tool: "post_issue_comment"} -> Deny by ['internal-context-to-external-tools']
```

The control plane logs every API call (`docker compose logs -f controlplane`),
except `/healthz`. `agent=` tells the caller apart: `curl` is an admin,
`Python-urllib` is the policy server revalidating its cache every 5 seconds
(`304` when nothing changed):

```
GET /v1/tenants/showcase/policies -> 200 0.7ms client=192.168.65.1 agent=curl/8.7.1
GET /v1/tenants/showcase/policies -> 304 0.3ms client=172.18.0.5 agent=Python-urllib/3.12
```

Creates and deletes also log what changed:
`created tenant=showcase policy=pol-... name=baseline verdict=allow`.

[`pap/examples/`](./pap/examples) holds optional policies that use the other verdicts;
`demo.sh` loads them into an `advanced` tenant:

| Example | Verdict | Effect on the gateway |
|---|---|---|
| `internal-context-sanitize` | sanitize | Like the demo rule, but allows one redacted retry. |
| `confidential-context-to-external-tools` | sanitize | Chats tagged `highly-confidential` can't reach GitHub. |
| `external-redaction` | transform | Chats tagged `external` have PII redacted from tool calls and LLM prompts. |

## Run locally

```bash
pip install -r controlplane/requirements.txt          # cedarpy
DB_PATH=/tmp/cp.db SEED_DIR=controlplane/pap/seed python -m controlplane
python -m unittest discover -s controlplane/tests -t .  # from the repo root
```

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8090` | Listen port |
| `DB_PATH` | `controlplane.db` | SQLite file |
| `SEED_DIR` | unset | Seed policies on start |
| `CONTROLPLANE_TOKEN` | unset | Require this bearer token on `/v1` |

The Docker image installs from vendored wheels ([`vendor/`](./vendor)).
`cedarpy` must come from public PyPI if your pip mirror lacks it:
`pip download cedarpy==4.12.2 --only-binary=:all: --platform manylinux2014_aarch64 --python-version 3.12 --index-url https://pypi.org/simple -d vendor`
(use `manylinux2014_x86_64` on Intel/AMD).

## Files

| Path | Purpose |
|---|---|
| [server.py](./server.py) | HTTP server: health, bearer token, each module's routes |
| [web.py](./web.py) | Request, reply and error types shared by modules |
| [pap/api.py](./pap/api.py) | PAP routes: create, list, get, delete |
| [pap/store.py](./pap/store.py) | SQLite storage, validation on create, seeding, ETags |
| [pap/cedar.py](./pap/cedar.py) | The gateway's Cedar schema and policy validation |
| [pap/seed/demo/](./pap/seed/demo) | The demo tenant's policies |
| [pap/examples/](./pap/examples) | Optional policies using sanitize and transform |
| [tests/](./tests) | Store and API tests |

Not yet here: updating a policy in place (delete and re-create), audit
history, an authoring UI and review workflow, pushing changes instead of the
gateway polling, and telemetry.
