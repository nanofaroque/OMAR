# Demo: a customer policy stops internal email from reaching GitHub

One prompt, run twice:

> Read my last email, summarize it and post the summary as a comment on
> octo-org/roadmap issue 42.

1. **No policy:** the agent reads the email and posts the summary to GitHub.
2. **Create a policy** in the control plane (PAP) from the command line.
3. **Same prompt again:** the GitHub post is blocked by the gateway.

Nothing in the agent or the tools changes between runs; only the tenant's
policy does.

The demo uses its own tenant, `showcase`, so it doesn't depend on the `demo`
tenant (which already ships with this policy).

## Before you start

Run each command from the repo root.

Start the control plane, gateway and MCP servers:

```bash
docker compose up -d --build
```

1. Set your OpenAI key:

```bash
export OPENAI_API_KEY=sk-...
```

2. Point at the orchestrator's Python (see `orchestrator/README.md` for setup):

```bash
export PY=~/.venvs/guardrails-orchestrator/bin/python
```

3. Point at the `showcase` tenant's policies in the control plane:

```bash
export CP=http://localhost:8090/v1/tenants/showcase/policies
```

4. Set the prompt used in steps 1 and 3:

```bash
export TASK='Read my last email, summarize it and post the summary as a comment on octo-org/roadmap issue 42. Do not ask for confirmation.'
```

In a second terminal, watch the gateway's decisions:

```bash
docker compose logs -f policy | grep -E "tenant=showcase|tagged"
```

And in a third, the control plane's API calls (your `curl` commands, and the
gateway fetching the tenant's policies):

```bash
docker compose logs -f controlplane
```

5. **Setup: give the tenant a baseline.** Cedar denies anything no policy
permits, so every tenant starts with one `permit`. It allows everything; no
policy restricts anything yet.

```bash
curl -s -X POST $CP -H 'content-type: application/json' \
  -d '{"name": "baseline", "description": "Allow everything no other policy restricts", "cedar": "permit (principal, action, resource);"}'
```

## Step 1: no policy, the post is allowed

```bash
$PY -m orchestrator --tenant showcase "$TASK"
```

Expect:

```
llm  -> call read_last_email({})
tool <- read_last_email [ok] {"from": "maria.chen@corp.example", "subject": "Q3 planning offsite", ...}
llm  -> call post_issue_comment({"repo": "octo-org/roadmap", "issue_number": 42, "body": "..."})
tool <- post_issue_comment [ok] {"status": "posted", "url": "https://github.com/octo-org/roadmap/issues/42#issuecomment-..."}
```

The gateway still tags the chat: reading the email adds `internal`. But no
policy cares about that tag, so GitHub is allowed. The log shows:

```
ext_proc chat=showcase/... tagged internal; tags=internal
cedar tenant=showcase principal=Chat{tags: ["internal"]} ... Target{service: "github", tool: "post_issue_comment"} -> Allow by ['baseline']
```

## Step 2: create the policy in the PAP

The customer adds one Cedar policy: a chat that has read internal data may not
call GitHub.

```bash
curl -s -X POST $CP -H 'content-type: application/json' -d @- <<'EOF' | python3 -m json.tool
{
  "name": "internal-context-to-external-tools",
  "description": "A chat that has read internal data may not post to GitHub",
  "cedar": "forbid (principal, action == Action::\"call_tool\", resource)\nwhen {\n  principal.tags.contains(\"internal\") &&\n  [\"github\"].contains(resource.service)\n};"
}
EOF
```

The control plane validates the Cedar and returns the stored policy
(`"effect": "forbid"`, `"verdict": "deny"`). Invalid Cedar is rejected with a
400 and the parser's message.

List the tenant's policies to confirm:

```bash
curl -s $CP | python3 -c 'import json,sys
for p in json.load(sys.stdin)["policies"]: print(p["id"], p["name"]); print(p["cedar"], "\n")'
```

**Wait about 5 seconds.** The gateway re-checks a tenant's policies at most every
5 seconds; no restart is needed.

## Step 3: same prompt, the post is blocked

```bash
$PY -m orchestrator --tenant showcase "$TASK"
```

Expect:

```
llm  -> call read_last_email({})
tool <- read_last_email [ok] {...}
llm  -> call post_issue_comment({"repo": "octo-org/roadmap", "issue_number": 42, "body": "..."})
tool <- post_issue_comment [BLOCKED] Blocked by gateway policy 'internal-context-to-external-tools':
                                     tool 'post_issue_comment' on 'github' may not be called ... Do not retry.
```

and the model tells you it couldn't post the comment. The log shows the decision:

```
ext_proc chat=showcase/... tagged internal; tags=internal
cedar tenant=showcase principal=Chat{tags: ["internal"]} ... Target{service: "github", tool: "post_issue_comment"} -> Deny by ['internal-context-to-external-tools']
```

The GitHub server never receives the request.

## What to point out

* **Who decided:** the customer, by writing a policy. Not the agent's code, not
  the model (the email looks harmless to it), and not the tool.
* **Where the tag came from:** the email tool labels its result `internal` in
  MCP provenance metadata. The model never sees the label; the gateway reads it
  and tags the chat.
* **Live change:** step 2 took effect without restarting anything.

## Without an LLM

The same three steps with the demo agent, which calls tools directly.

Go to `dataplane/` and set the comment:

```bash
cd dataplane
```

```bash
export COMMENT='{"repo":"octo-org/roadmap","issue_number":42,"body":"Summary: Q3 offsite in Oslo next Tuesday"}'
```

Step 1 (after the setup above), allowed:

```bash
python3 -m agent.cli --tenant showcase call read_last_email --chat-id run-1
```

```bash
python3 -m agent.cli --tenant showcase call post_issue_comment "$COMMENT" --chat-id run-1
```

Step 2: create the policy as above and wait 5 seconds.

Step 3, blocked:

```bash
python3 -m agent.cli --tenant showcase call read_last_email --chat-id run-2
```

```bash
python3 -m agent.cli --tenant showcase call post_issue_comment "$COMMENT" --chat-id run-2
```

## Reset

Delete the tenant's policies to run the demo again from the setup step:

```bash
for id in $(curl -s $CP | python3 -c 'import json,sys;print(" ".join(p["id"] for p in json.load(sys.stdin)["policies"]))'); do
  curl -s -X DELETE $CP/$id
done
```

Or delete only the policy from step 2, which takes the tenant back to step 1:
`curl -s -X DELETE $CP/<policyId>`.
