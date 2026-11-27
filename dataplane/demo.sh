#!/usr/bin/env bash
# MCP agent -> Envoy -> tenant Cedar policies (from the control plane) -> MCP tool servers.
# Requires `docker compose up -d --build` from the repo root.
set -euo pipefail
cd "$(dirname "$0")"

CONTROLPLANE="${CONTROLPLANE:-http://localhost:8090}"
step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
agent() { python3 -m agent.cli "$@" || true; }
compose() { docker compose -f ../docker-compose.yml "$@"; }
cedar_log() { compose logs --since 10s policy 2>/dev/null | grep -o 'cedar tenant=.*' | grep call_tool || true; }

step "The demo tenant's Cedar policies (control plane)"
curl -s "$CONTROLPLANE/v1/tenants/demo/policies" \
  | python3 -c 'import json,sys
for p in json.load(sys.stdin)["policies"]:
    print("  # " + p["name"] + "\n  " + p["cedar"].strip().replace("\n", "\n  ") + "\n")'

step "Discover tools on every MCP server (server/discover + tools/list)"
agent tools

C='{"repo":"octo-org/roadmap","issue_number":42,"body":"Summary: Q3 offsite in Oslo next Tuesday"}'

step "Fresh chat, no internal data: posting a GitHub comment is allowed"
agent call post_issue_comment "$C"

step "Read last email (classified internal) -> chat holds internal -> GitHub comment denied (external)"
chat="email-$$"
agent call read_last_email --chat-id "$chat"
agent call post_issue_comment "$C" --chat-id "$chat"
printf '\n  What Cedar evaluated:\n'
cedar_log | sed 's/^/  /' | tail -2

# The rest uses an "advanced" tenant with the example policies:
# sanitize (block + one redacted retry), transform (redact), highly-confidential.
for f in ../controlplane/pap/seed/demo/baseline.cedar ../controlplane/pap/examples/*.cedar; do
  python3 -c 'import json,sys,pathlib; f=pathlib.Path(sys.argv[1]); print(json.dumps({"name": f.stem, "cedar": f.read_text()}))' "$f" \
    | curl -s -o /dev/null -X POST "$CONTROLPLANE/v1/tenants/advanced/policies" -H 'content-type: application/json' -d @-
done  # 409 when already created: fine

step "[advanced] internal -> GitHub: sanitize; the agent retries once and the gateway redacts it"
chat="adv-$$"
agent --tenant advanced call read_last_email --chat-id "$chat" >/dev/null
agent --tenant advanced call post_issue_comment '{"repo":"octo-org/roadmap","issue_number":42,"body":"Offsite is confirmed, ask ana@corp.com"}' --chat-id "$chat" --sanitize auto

step "[advanced] highly-confidential -> send_email allowed, GitHub blocked"
agent --tenant advanced call send_email '{"to":"ana@corp.com","subject":"Q3"}' --tags highly-confidential
agent --tenant advanced call post_issue_comment "$C" --tags highly-confidential --sanitize never

step "[advanced] external -> GitHub: gateway redacts arguments in flight (transform)"
agent --tenant advanced call post_issue_comment '{"repo":"octo-org/roadmap","issue_number":42,"body":"Contact ana.lopez@corp.com"}' --tags external

step "Wire trace of one blocked call (JSON-RPC over Streamable HTTP)"
chat="trace-$$"
agent call read_last_email --chat-id "$chat" >/dev/null
# Keep only the tools/call request and its response from the trace.
python3 -m agent.cli --trace call post_issue_comment "$C" --chat-id "$chat" 2>&1 >/dev/null \
  | awk '/^    (>>>|<<<)/ { if (keep) printf "%s", block; block = ""; keep = 0 }
         { block = block $0 "\n" } /tools\/call|isError/ { keep = 1 }
         END { if (keep) printf "%s", block }' || true
printf '\n'
