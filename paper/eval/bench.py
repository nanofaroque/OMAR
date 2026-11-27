"""Measurements for the paper (scenarios, latency, Cedar scaling, policy
propagation). With the stack running (docker compose up -d --build), from the
repo root:
docker run --rm --network agent-gate_default -v "$PWD":/r -v "$PWD"/paper/eval:/b \
  -e PYTHONPATH=/r/dataplane --entrypoint python dataplane-policy:latest /b/bench.py
"""
import json
import statistics
import sys
import time
import uuid
from urllib.request import Request, urlopen

import mcpwire as w
from agent.mcp_client import McpClient, McpError
from policy.decision import Policy

GW = "http://envoy:10000"
CP = "http://controlplane:8090"
EMAIL = "http://email:8083/mcp"
GITHUB = "http://github:8084/mcp"
COMMENT = {"repo": "octo-org/roadmap", "issue_number": 42, "body": "Summary: Q3 offsite in Oslo"}
BASELINE = "permit (principal, action, resource);"
FORBID = ('forbid (principal, action == Action::"call_tool", resource) when '
          '{ principal.tags.contains("internal") && ["github"].contains(resource.service) };')
SANITIZE = '@verdict("sanitize")\n' + FORBID
TRANSFORM = ('@verdict("transform")\npermit (principal, action in [Action::"call_tool", Action::"invoke"], resource) '
             'when { principal.tags.contains("external") };')
OUT = {}


def cp(method, path, body=None):
    req = Request(CP + path, method=method, data=json.dumps(body).encode() if body else None,
                  headers={"content-type": "application/json"})
    with urlopen(req, timeout=10) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def tenant(name, *policies):
    t = f"{name}-{uuid.uuid4().hex[:6]}"
    for i, cedar in enumerate(policies):
        cp("POST", f"/v1/tenants/{t}/policies", {"name": f"{name}-{i}", "cedar": cedar})
    return t


def client(url, t=None, chat=None, gateway=GW):
    return McpClient("x", url, gateway, tenant_id=t, chat_id=chat or str(uuid.uuid4()))


def outcome(fn):
    """allow / deny / sanitize / http-<code>, plus the raw result."""
    try:
        res = fn()
    except McpError as e:
        return f"http-{e.status}", None
    pol = (res.get("_meta") or {}).get(w.META_POLICY)
    if res.get("isError") and pol:
        return pol["decision"] + (" (retry)" if pol.get("retry") else ""), res
    gw = (res.get("_meta") or {}).get(w.META_GATEWAY, {})
    return gw.get("decision", "forwarded"), res


# ------------------------------------------------------------------ scenarios
def scenarios():
    allow_t = tenant("allow", BASELINE)
    deny_t = tenant("deny", BASELINE, FORBID)
    san_t = tenant("san", BASELINE, SANITIZE)
    tr_t = tenant("tr", BASELINE, TRANSFORM)
    rows = []

    def row(name, expect, got, note=""):
        rows.append({"scenario": name, "expected": expect, "observed": got, "ok": got.startswith(expect), "note": note})

    chat = str(uuid.uuid4())
    outcome(lambda: client(EMAIL, allow_t, chat).call_tool("read_last_email", {}))
    row("read email, then post to GitHub; baseline only", "allow",
        outcome(lambda: client(GITHUB, allow_t, chat).call_tool("post_issue_comment", COMMENT))[0])

    chat = str(uuid.uuid4())
    outcome(lambda: client(EMAIL, deny_t, chat).call_tool("read_last_email", {}))
    row("read email, then post to GitHub; with forbid", "deny",
        outcome(lambda: client(GITHUB, deny_t, chat).call_tool("post_issue_comment", COMMENT))[0])
    row("later GitHub call in the same chat", "deny",
        outcome(lambda: client(GITHUB, deny_t, chat).call_tool("post_issue_comment", COMMENT))[0])
    row("same chat id, other tenant", "allow",
        outcome(lambda: client(GITHUB, allow_t, chat).call_tool("post_issue_comment", COMMENT))[0])
    row("post to GitHub in a fresh chat", "allow",
        outcome(lambda: client(GITHUB, deny_t).call_tool("post_issue_comment", COMMENT))[0])
    row("caller adds tag internal", "deny",
        outcome(lambda: client(GITHUB, deny_t).call_tool("post_issue_comment", COMMENT, ["internal"]))[0])

    chat = str(uuid.uuid4())
    outcome(lambda: client(EMAIL, san_t, chat).call_tool("read_last_email", {}))
    leak = dict(COMMENT, body="Contact maria.chen@corp.example or 555-201-7788")
    row("sanitize: first post", "sanitize (retry)",
        outcome(lambda: client(GITHUB, san_t, chat).call_tool("post_issue_comment", leak))[0])
    got, res = outcome(lambda: client(GITHUB, san_t, chat).call_tool("post_issue_comment", leak))
    seen = ((res or {}).get("_meta", {}).get(w.META_GATEWAY, {}).get("arguments_as_received") or {}).get("body")
    row("sanitize: the one retry", "transform", got, f"server received: {seen}")
    row("sanitize: a second retry", "sanitize",
        outcome(lambda: client(GITHUB, san_t, chat).call_tool("post_issue_comment", leak))[0])

    got, res = outcome(lambda: client(GITHUB, tr_t).call_tool(
        "post_issue_comment", dict(COMMENT, body="SSN 123-45-6789, card 4111 1111 1111 1111"), ["external"]))
    seen = ((res or {}).get("_meta", {}).get(w.META_GATEWAY, {}).get("arguments_as_received") or {}).get("body")
    row("transform: PII in arguments", "transform", got, f"server received: {seen}")

    row("Host names the control plane", "deny",
        outcome(lambda: client("http://controlplane:8090/mcp", allow_t).call_tool("x", {}))[0])
    row("no tenant: tools/list", "forwarded", outcome(lambda: {"_meta": {}, "tools": client(GITHUB).list_tools()})[0])
    row("no tenant: tools/call", "deny",
        outcome(lambda: client(GITHUB).call_tool("post_issue_comment", COMMENT))[0])
    row("unknown tenant", "deny",
        outcome(lambda: client(GITHUB, "no-such-tenant").call_tool("post_issue_comment", COMMENT))[0])

    def raw(body, headers):
        req = Request(GW + "/mcp", data=json.dumps(body).encode(),
                      headers={"content-type": "application/json", "host": "github:8084", **headers})
        try:
            with urlopen(req, timeout=10) as r:
                return f"http-{r.status}"
        except Exception as e:
            return f"http-{getattr(e, 'code', '?')}"

    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "post_issue_comment", "arguments": COMMENT,
                       "_meta": {w.META_TENANT_ID: allow_t}}}
    row("JSON-RPC batch", "http-400", raw([call], {}))
    row("Mcp-Name header disagrees with body", "http-400",
        raw(call, {w.H_METHOD: "tools/call", w.H_NAME: "read_last_email"}))
    OUT["scenarios"] = rows


# ------------------------------------------------------------------ latency
def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def timed(fn, n, warm=50):
    for _ in range(warm):
        fn()
    xs = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        xs.append((time.perf_counter() - t0) * 1000)
    return {"n": n, "p50": round(pct(xs, 50), 4), "p90": round(pct(xs, 90), 4),
            "p99": round(pct(xs, 99), 4), "mean": round(statistics.mean(xs), 4)}


def latency(n):
    t = tenant("lat", BASELINE, FORBID)
    tr_t = tenant("lattr", BASELINE, TRANSFORM)
    email_chat, gh_chat, tr_chat, tagged = (str(uuid.uuid4()) for _ in range(4))
    client(EMAIL, t, tagged).call_tool("read_last_email", {})
    cases = {
        "email direct": (lambda: client(EMAIL, gateway="http://email:8083").call_tool("read_last_email", {}), "-"),
        "email via gateway (allow)": (lambda: client(EMAIL, t, email_chat).call_tool("read_last_email", {}), "allow"),
        "github direct": (lambda: client(GITHUB, gateway="http://github:8084").call_tool("post_issue_comment", COMMENT), "-"),
        "github via gateway (allow)": (lambda: client(GITHUB, t, gh_chat).call_tool("post_issue_comment", COMMENT), "allow"),
        "github via gateway (transform)": (lambda: client(GITHUB, tr_t, tr_chat).call_tool("post_issue_comment", COMMENT, ["external"]), "transform"),
        "github via gateway (deny)": (lambda: client(GITHUB, t, tagged).call_tool("post_issue_comment", COMMENT), "deny"),
    }
    r = {}
    for name, (fn, expect) in cases.items():
        got = outcome(fn)[0]
        assert got == expect, (name, got, expect)
        r[name] = timed(fn, n)
        got = outcome(fn)[0]
        assert got == expect, (name, "after", got, expect)
    OUT["latency_ms"] = r


# ------------------------------------------------------------------ Cedar scaling
def cedar_scaling(n=3000):
    r = {}
    for size in (2, 10, 100, 1000):
        records = [{"id": "b", "name": "baseline", "cedar": BASELINE}]
        for i in range(size - 1):
            records.append({"id": f"p{i}", "name": f"p{i}", "cedar":
                            f'forbid (principal, action == Action::"call_tool", resource) when '
                            f'{{ principal.tags.contains("label{i}") && ["svc{i}"].contains(resource.service) }};'})
        pol = Policy(records)
        tags = ["internal", "label3"]
        r[size] = timed(lambda: pol.evaluate("github", tags, "post_issue_comment"), n, warm=200)
        r[size] = {k: (round(v * 1000, 1) if k != "n" else v) for k, v in r[size].items()}  # microseconds
    OUT["cedar_eval_us"] = r


# ------------------------------------------------------------------ propagation
def propagation(rounds):
    t = tenant("prop", BASELINE)
    chat = str(uuid.uuid4())
    client(EMAIL, t, chat).call_tool("read_last_email", {})
    post = lambda: outcome(lambda: client(GITHUB, t, chat).call_tool("post_issue_comment", COMMENT))[0]
    adds, removes = [], []
    for _ in range(rounds):
        assert post() == "allow", "expected allow before the policy"
        t0 = time.monotonic()
        pid = cp("POST", f"/v1/tenants/{t}/policies", {"name": "forbid", "cedar": FORBID})["id"]
        while post() != "deny":
            time.sleep(0.02)
        adds.append(time.monotonic() - t0)
        t0 = time.monotonic()
        cp("DELETE", f"/v1/tenants/{t}/policies/{pid}")
        while post() != "allow":
            time.sleep(0.02)
        removes.append(time.monotonic() - t0)
    f = lambda xs: {"n": len(xs), "min": round(min(xs), 2), "median": round(statistics.median(xs), 2),
                    "max": round(max(xs), 2)}
    OUT["propagation_s"] = {"add_forbid": f(adds), "remove_forbid": f(removes)}


if __name__ == "__main__":
    what = sys.argv[1:] or ["scenarios", "cedar", "latency", "propagation"]
    if "scenarios" in what:
        scenarios()
    if "cedar" in what:
        cedar_scaling()
    if "latency" in what:
        latency(1000)
    if "propagation" in what:
        propagation(10)
    print(json.dumps(OUT, indent=1))
