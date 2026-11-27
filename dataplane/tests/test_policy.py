"""Unit tests for Cedar decisions, chat state, the gateway services, and redaction."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from envoy.service.auth.v3 import external_auth_pb2 as auth
from google.rpc import code_pb2

import mcpwire as w
from agent.cli import sanitize
from policy.decision import Policy, PolicyStore, Verdict, parse_tags, service_from_authority
from envoy.service.ext_proc.v3 import external_processor_pb2 as ext_proc

from policy import mcp
from policy.detectors import redact_path, scan
from policy.server import DECISION_HEADER, REDACTIONS_HEADER, ExternalProcessor, PolicyService
from policy.state import ChatStore


class DetectorTests(unittest.TestCase):
    def test_clean_payload_is_unchanged(self):
        for payload in ("", '{"location":"Seattle"}'):
            with self.subTest(payload=payload):
                result = scan(payload)
                self.assertEqual(result.redacted, payload)
                self.assertEqual(result.redaction_count, 0)

    def test_masks_pii(self):
        result = scan('{"ssn":"123-45-6789","email":"a.b@corp.com"}')
        self.assertEqual(result.redaction_count, 2)
        self.assertEqual(
            result.redacted,
            '{"ssn":"[REDACTED:pii.ssn:6789]","email":"[REDACTED:pii.email@corp.com]"}',
        )

    def test_credit_card_requires_luhn(self):
        self.assertEqual(scan("4111 1111 1111 1111").redaction_count, 1)
        self.assertEqual(scan("4111 1111 1111 1112").redaction_count, 0)

    def test_phone_and_private_ip(self):
        self.assertEqual(scan("206-555-1234").redacted, "[REDACTED:pii.phone:1234]")
        self.assertEqual(scan("10.4.12.9").redacted, "[REDACTED:internal.private_ip]")

    def test_non_redactable_patterns_stay_unchanged(self):
        for payload in (
            '{"api_key":"sk-live-abcdef1234567890"}',
            "AKIAIOSFODNN7EXAMPLE",
            "-----BEGIN RSA PRIVATE KEY-----abc-----END RSA PRIVATE KEY-----",
            "note: TOP SECRET plan",
            '{"token":"4111111111111111"}',
        ):
            with self.subTest(payload=payload):
                result = scan(payload)
                self.assertEqual(result.redacted, payload)
                self.assertEqual(result.redaction_count, 0)

    def test_non_redactable_overlap_does_not_hide_other_pii(self):
        result = scan('{"token":"4111111111111111","ssn":"123-45-6789"}')
        self.assertEqual(result.redaction_count, 1)
        self.assertIn('"token":"4111111111111111"', result.redacted)
        self.assertNotIn("123-45-6789", result.redacted)

    def test_scanning_redacted_text_again_changes_nothing(self):
        once = scan('{"body":"ask ana@corp.com, call 206-555-1234, ssn 123-45-6789"}')
        self.assertEqual(once.redaction_count, 3)
        twice = scan(once.redacted)
        self.assertEqual((twice.redacted, twice.redaction_count), (once.redacted, 0))

    def test_redact_path_rewrites_only_sensitive_values(self):
        new_path, count = redact_path("/v1/search?q=Paris&ssn=123-45-6789")
        self.assertEqual(count, 1)
        self.assertIn("q=Paris", new_path)
        self.assertNotIn("123-45-6789", new_path)
        for path in ("/v1/search", "/v1/search?q=Paris"):
            self.assertEqual(redact_path(path), (path, 0))


PAP_DIR = Path(__file__).resolve().parents[2] / "controlplane" / "pap"


def records(*files: Path) -> list[dict]:
    return [{"id": f"pol-{f.stem}", "name": f.stem, "cedar": f.read_text()} for f in files]


# The demo tenant, as the control plane seeds it: baseline permit + "internal -> no external tools (GitHub)".
DEMO = records(*sorted((PAP_DIR / "seed" / "demo").glob("*.cedar")))
# Baseline plus the example policies: sanitize, transform, highly-confidential.
RECORDS = records(PAP_DIR / "seed" / "demo" / "baseline.cedar",
                  *sorted((PAP_DIR / "examples").glob("*.cedar")))
BASELINE = "permit (principal, action, resource);"


def cedar_policy(*texts: str) -> Policy:
    return Policy([{"id": f"p{i}", "name": f"p{i}", "cedar": text} for i, text in enumerate(texts)])


class StaticStore:
    """Every tenant gets the same policy."""

    def __init__(self, policy: Policy | None = None):
        self.policy = policy or Policy(RECORDS)

    def current(self, tenant) -> Policy:
        return self.policy


class DemoTenantTests(unittest.TestCase):
    """The simple case: a chat whose context holds "internal" may not post to GitHub (external)."""

    policy = Policy(DEMO)

    def test_internal_context_blocks_external_tools(self):
        decision = self.policy.evaluate("github", {"internal"}, "post_issue_comment")
        self.assertEqual((decision.verdict, decision.rule, decision.matched_tags),
                         (Verdict.DENY, "internal-context-to-external-tools", ("internal",)))
        self.assertEqual(
            decision.cedar,
            'principal=Chat{tags: ["internal"]} action=Action::"call_tool" '
            'resource=Target{service: "github", tool: "post_issue_comment"} '
            "-> Deny by ['internal-context-to-external-tools']",
        )

    def test_everything_else_is_allowed(self):
        for service, tags, tool in (
            ("github", set(), "post_issue_comment"),    # no internal data in the chat
            ("github", {"public"}, "post_issue_comment"),
            ("email", {"internal"}, "send_email"),      # email may see internal data
            ("github", {"internal"}, None),             # discovery is not a tool call
            ("api.openai.com", {"internal"}, ""),       # nor is an LLM call
        ):
            with self.subTest(service=service, tags=tags, tool=tool):
                decision = self.policy.evaluate(service, tags, tool)
                self.assertEqual(decision.verdict, Verdict.ALLOW)
                self.assertIn("-> Allow by ['baseline']", decision.cedar)


class DecisionTests(unittest.TestCase):
    policy = Policy(RECORDS)

    def test_tags_are_exact_case_insensitive_comma_separated_tokens(self):
        self.assertEqual(parse_tags(" internal, External ,,"), {"internal", "external"})
        self.assertEqual(parse_tags(" , "), frozenset())

    def test_service_from_authority(self):
        for authority, expected in (
            ("github:8084", "github"),
            ("GitHub", "github"),
            ("[::1]:80", "::1"),
            ("", ""),
        ):
            with self.subTest(authority=authority):
                self.assertEqual(service_from_authority(authority), expected)

    def test_demo_tenant_policies(self):
        for service, tags, tool, expected in (
            ("github", "highly-confidential", "t", Verdict.SANITIZE),
            ("github", "internal, Highly-Confidential", "t", Verdict.SANITIZE),
            ("email", "highly-confidential", "t", Verdict.ALLOW),
            ("github", "internal", "t", Verdict.SANITIZE),
            ("github", "Internal", "t", Verdict.SANITIZE),
            ("email", "internal", "t", Verdict.ALLOW),
            ("github", "public", "t", Verdict.ALLOW),
            ("github", "", "t", Verdict.ALLOW),
            ("new-tool", "highly-confidential", "t", Verdict.ALLOW),
            ("email", "external", "t", Verdict.TRANSFORM),
            ("api.openai.com", "external", "", Verdict.TRANSFORM),
            ("github", "external,highly-confidential", "t", Verdict.SANITIZE),  # forbid beats permit
            ("github", "not-external", "t", Verdict.ALLOW),
        ):
            with self.subTest(service=service, tags=tags):
                self.assertEqual(self.policy.evaluate(service, tags, tool).verdict, expected)

    def test_gateway_hosts_are_denied_whatever_the_tenant_allows(self):
        for service in ("localhost", "127.0.0.1", "policy", "controlplane", "envoy", ""):
            with self.subTest(service=service):
                decision = self.policy.evaluate(service, "", "t")
                self.assertEqual((decision.verdict, decision.rule), (Verdict.DENY, "gateway-internal-hosts"))

    def test_decision_reports_policy_name_and_matched_tags(self):
        decision = self.policy.evaluate("github", "internal,public", "post_issue_comment")
        self.assertEqual(decision.rule, "internal-context-sanitize")
        self.assertEqual(decision.matched_tags, ("internal",))
        self.assertEqual(decision.tool, "post_issue_comment")

    def test_accepts_a_tag_set(self):
        self.assertEqual(self.policy.evaluate("github", {"Highly-Confidential"}, "t").verdict, Verdict.SANITIZE)
        self.assertEqual(self.policy.evaluate("github", frozenset(), "t").verdict, Verdict.ALLOW)

    def test_cedar_denies_by_default(self):
        decision = cedar_policy().evaluate("github", "", "t")
        self.assertEqual((decision.verdict, decision.rule), (Verdict.DENY, "no-permit"))
        scoped = cedar_policy('permit (principal, action, resource) when { resource.service == "email" };')
        self.assertEqual(scoped.evaluate("email", "", "t").verdict, Verdict.ALLOW)
        self.assertEqual(scoped.evaluate("github", "", "t").verdict, Verdict.DENY)

    def test_deny_beats_sanitize(self):
        policy = cedar_policy(
            BASELINE,
            '@verdict("sanitize") forbid (principal, action, resource) when { principal.tags.contains("a") };',
            'forbid (principal, action, resource) when { principal.tags.contains("b") };',
        )
        self.assertEqual(policy.evaluate("x", "a", "t").verdict, Verdict.SANITIZE)
        self.assertEqual(policy.evaluate("x", "a,b", "t").verdict, Verdict.DENY)

    def test_tool_scoped_policies(self):
        policy = cedar_policy(
            BASELINE,
            'forbid (principal, action == Action::"call_tool", resource) when { principal.tags.contains("secret")'
            ' && resource.service == "email" && resource.tool like "send_*" };',
        )
        self.assertEqual(policy.evaluate("email", "secret", "send_email").verdict, Verdict.DENY)
        self.assertEqual(policy.evaluate("email", "secret", "list_inbox").verdict, Verdict.ALLOW)
        self.assertEqual(policy.evaluate("email", "secret", "Send_Email").verdict, Verdict.ALLOW)

    def test_actions_separate_calls_discovery_and_llm(self):
        # tool=None: server/discover, tools/list; tool="": a non-MCP request.
        self.assertEqual(self.policy.evaluate("github", "highly-confidential", None).verdict, Verdict.ALLOW)
        self.assertEqual(self.policy.evaluate("github", "external", None).verdict, Verdict.ALLOW)
        only_llm = cedar_policy(BASELINE, 'forbid (principal, action == Action::"invoke", resource);')
        self.assertEqual(only_llm.evaluate("api.openai.com", "", "").verdict, Verdict.DENY)
        self.assertEqual(only_llm.evaluate("github", "", "t").verdict, Verdict.ALLOW)
        self.assertEqual(only_llm.evaluate("github", "", None).verdict, Verdict.ALLOW)
        service_wide = cedar_policy(BASELINE, 'forbid (principal, action, resource) when { resource.service == "x" };')
        self.assertEqual(service_wide.evaluate("x", "", None).verdict, Verdict.DENY)

    def test_records_must_be_single_static_policies(self):
        for cedar in ("permit (principal, action, resource); permit (principal, action, resource);",
                      "permit (principal"):
            with self.subTest(cedar=cedar), self.assertRaises(ValueError):
                Policy([{"id": "x", "cedar": cedar}])


class FakeResponse(io.BytesIO):
    def __init__(self, body: dict, etag: str):
        super().__init__(json.dumps(body).encode())
        self.headers = {"etag": etag}


class FakeControlPlane:
    def __init__(self):
        self.policies = {"demo": DEMO}
        self.requests = []
        self.down = False

    def __call__(self, request, timeout):
        self.requests.append(request)
        if self.down:
            raise URLError("connection refused")
        tenant = request.full_url.rsplit("/", 2)[-2]
        body = {"tenantId": tenant, "policies": self.policies.get(tenant, [])}
        tag = '"%d"' % hash(json.dumps(body))
        if request.get_header("If-none-match") == tag:
            raise HTTPError(request.full_url, 304, "Not Modified", {}, None)
        return FakeResponse(body, tag)


class PolicyStoreTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.cp = FakeControlPlane()
        self.store = PolicyStore("http://cp:8090", token="t0k", refresh=5, clock=lambda: self.now, opener=self.cp)

    def test_fetches_per_tenant_and_caches(self):
        self.assertEqual(self.store.current("demo").evaluate("github", "internal", "t").verdict, Verdict.DENY)
        self.store.current("demo")
        self.assertEqual(len(self.cp.requests), 1)
        request = self.cp.requests[0]
        self.assertEqual(request.full_url, "http://cp:8090/v1/tenants/demo/policies")
        self.assertEqual(request.get_header("Authorization"), "Bearer t0k")
        # A tenant with no policies denies everything (Cedar's default).
        self.assertEqual(self.store.current("acme").evaluate("github", "", "t").verdict, Verdict.DENY)

    def test_refreshes_with_etag_and_picks_up_changes(self):
        self.store.current("demo")
        self.now = 6
        self.store.current("demo")
        self.assertIsNotNone(self.cp.requests[1].get_header("If-none-match"))
        self.cp.policies["demo"] = [
            {"id": "p", "name": "deny-github",
             "cedar": 'forbid (principal, action, resource) when { resource.service == "github" };'},
            {"id": "b", "name": "baseline", "cedar": BASELINE},
        ]
        self.assertEqual(self.store.current("demo").evaluate("github", "", "t").verdict, Verdict.ALLOW)  # cached
        self.now = 12
        decision = self.store.current("demo").evaluate("github", "", "t")
        self.assertEqual((decision.verdict, decision.rule), (Verdict.DENY, "deny-github"))

    def test_keeps_last_good_policy_when_the_control_plane_fails(self):
        self.store.current("demo")
        self.cp.down = True
        self.now = 6
        decision = self.store.current("demo").evaluate("github", "internal", "t")
        self.assertEqual(decision.rule, "internal-context-to-external-tools")
        self.cp.down = False
        self.cp.policies["demo"] = [{"id": "bad", "cedar": "permit (principal"}]
        self.now = 12
        decision = self.store.current("demo").evaluate("github", "internal", "t")
        self.assertEqual(decision.rule, "internal-context-to-external-tools")

    def test_fails_closed(self):
        self.cp.down = True
        decision = self.store.current("demo").evaluate("github", "", "t")
        self.assertEqual((decision.verdict, decision.rule), (Verdict.DENY, "policy-unavailable"))
        for tenant, rule in ((None, "no-tenant"), ("", "no-tenant"), ("../admin", "invalid-tenant")):
            with self.subTest(tenant=tenant):
                self.assertEqual(self.store.current(tenant).evaluate("github", "", "t").rule, rule)
                self.assertEqual(self.store.current(tenant).evaluate("api.openai.com", "", "").verdict, Verdict.DENY)
        # Discovery needs no tenant (MCP clients probe before calling), except to the gateway's own hosts.
        self.assertEqual(self.store.current(None).evaluate("github", "", None).verdict, Verdict.ALLOW)
        self.assertEqual(self.store.current(None).evaluate("policy", "", None).verdict, Verdict.DENY)
        self.assertEqual(self.store.current("../admin").evaluate("github", "", None).verdict, Verdict.DENY)
        self.assertEqual(len(self.cp.requests), 1)  # invalid tenants never reach the control plane


class ChatStoreTests(unittest.TestCase):
    def test_tags_accumulate_per_chat_and_are_normalised(self):
        chats = ChatStore()
        chats.add_tags("a", [" Internal ", ""])
        chats.add_tags("a", ["highly-confidential"])
        chats.add_tags("b", ["external"])
        self.assertEqual(chats.tags("a"), {"internal", "highly-confidential"})
        self.assertEqual(chats.tags("b"), {"external"})
        self.assertEqual(chats.tags(None), frozenset())
        chats.add_tags(None, ["x"])  # no chat: nothing to keep

    def test_retry_grant_is_single_use_and_per_tool(self):
        chats = ChatStore()
        chats.grant_retry("a", "github", "post_issue_comment")
        self.assertFalse(chats.take_retry("a", "email", "post_issue_comment"))
        self.assertFalse(chats.take_retry("b", "github", "post_issue_comment"))
        self.assertTrue(chats.take_retry("a", "github", "post_issue_comment"))
        self.assertFalse(chats.take_retry("a", "github", "post_issue_comment"))
        self.assertFalse(chats.take_retry(None, "github", "post_issue_comment"))

    def test_idle_chats_expire_and_size_is_bounded(self):
        now = [0.0]
        chats = ChatStore(ttl=10, max_chats=2, clock=lambda: now[0])
        chats.add_tags("a", ["x"])
        now[0] = 5
        chats.add_tags("b", ["y"])
        now[0] = 11  # "a" idle for 11s
        self.assertEqual(chats.tags("a"), frozenset())
        self.assertEqual(chats.tags("b"), {"y"})
        chats.add_tags("c", ["z"])
        chats.add_tags("d", ["w"])  # over max_chats: least recently used goes
        self.assertEqual(chats.tags("b"), frozenset())
        self.assertEqual(chats.tags("d"), {"w"})


class CheckTests(unittest.TestCase):
    def check(self, host: str, tags: str | None):
        request = auth.CheckRequest()
        http = request.attributes.request.http
        http.host = host
        http.path = "/admin?ssn=123-45-6789"
        http.raw_body = b'{"note":"TOP SECRET","ssn":"123-45-6789"}'
        http.headers.update({
            "level": "RESTRICTED",
            "x-user": "admin",
            "tags": "external",  # no longer trusted: tags live in the chat
            DECISION_HEADER: "spoofed",
            REDACTIONS_HEADER: "999",
        })
        chats = ChatStore()
        http.headers[w.H_TENANT_ID] = "demo"
        if tags is not None:
            http.headers[w.H_CHAT_ID] = "chat-1"
            chats.add_tags("demo/chat-1", parse_tags(tags))
        with patch("policy.server.scan") as scan_body, patch("policy.server.redact_path") as scan_path:
            response = PolicyService(StaticStore(), chats).Check(request, None)
        scan_body.assert_not_called()
        scan_path.assert_not_called()
        return response

    def test_forwarded_verdicts_emit_minimal_headers(self):
        for tags, expected in ((None, "allow"), ("public", "allow"), ("external", "transform")):
            with self.subTest(tags=tags):
                response = self.check("github:8084", tags)
                self.assertEqual(response.status.code, code_pb2.OK)
                self.assertTrue(response.HasField("ok_response"))
                self.assertEqual(
                    {h.header.key: h.header.value for h in response.ok_response.headers},
                    {DECISION_HEADER: expected, REDACTIONS_HEADER: "0"},
                )
                for header in response.ok_response.headers:
                    self.assertEqual(header.append_action, header.OVERWRITE_IF_EXISTS_OR_ADD)

    def test_sanitize_returns_403_with_explanation(self):
        response = self.check("github:8084", "highly-confidential")
        self.assertEqual(response.status.code, code_pb2.PERMISSION_DENIED)
        self.assertEqual(response.denied_response.status.code, 403)
        body = json.loads(response.denied_response.body)
        self.assertEqual(body["decision"], "sanitize")
        self.assertEqual(body["service"], "github")
        self.assertEqual(body["matched_tags"], ["highly-confidential"])

    def test_email_allows_highly_confidential(self):
        self.assertEqual(self.check("email:8083", "highly-confidential").status.code, code_pb2.OK)


def mcp_call(name, arguments=None, rpc_id=7, chat_id=None, tags=None, tenant="demo"):
    meta = {}
    if tenant:
        meta[w.META_TENANT_ID] = tenant
    if chat_id:
        meta[w.META_CHAT_ID] = chat_id
    if tags is not None:
        meta[w.META_TAGS] = tags
    return {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}, "_meta": meta}}


class McpCheckTests(unittest.TestCase):
    def setUp(self):
        self.chats = ChatStore()

    def check(self, host, message, tags=None, headers=None):
        """``tags`` are sent as the caller's added tags for chat "c"."""
        if tags is not None and isinstance(message, dict):
            message = json.loads(json.dumps(message))
            message["params"].setdefault("_meta", {}).update(
                {w.META_TENANT_ID: "demo", w.META_CHAT_ID: "c", w.META_TAGS: tags.split(",")})
        request = auth.CheckRequest()
        http = request.attributes.request.http
        http.host = host
        http.raw_body = message if isinstance(message, bytes) else json.dumps(message).encode()
        http.headers.update(headers or {})
        return PolicyService(StaticStore(), self.chats).Check(request, None)

    def test_blocked_tool_call_is_an_mcp_tool_error_with_same_id(self):
        response = self.check("github:8084", mcp_call("post_issue_comment", {"repo": "octo-org/roadmap"}, "abc"),
                              "internal,highly-confidential", {"mcp-name": "post_issue_comment"})
        self.assertEqual(response.status.code, code_pb2.PERMISSION_DENIED)
        self.assertEqual(response.denied_response.status.code, 200)
        reply = json.loads(response.denied_response.body)
        self.assertEqual(reply["id"], "abc")
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(reply["result"]["resultType"], "complete")
        self.assertIn("Remove the confidential content", reply["result"]["content"][0]["text"])
        policy = reply["result"]["_meta"][w.META_POLICY]
        self.assertEqual(policy["decision"], "sanitize")
        self.assertEqual(policy["tool"], "post_issue_comment")
        self.assertEqual(policy["rule"], "confidential-context-to-external-tools")
        self.assertEqual(policy["matched_tags"], ["highly-confidential", "internal"])
        self.assertTrue(policy["retry"])

    def test_tags_header_is_ignored(self):
        response = self.check("github:8084", mcp_call("post_issue_comment"), None, {"tags": "highly-confidential"})
        self.assertEqual(response.status.code, code_pb2.OK)

    def test_chat_tags_persist_and_cannot_be_removed(self):
        self.check("email:8083", {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                   "highly-confidential")
        # Later calls in the chat add nothing, yet the chat is still tagged.
        response = self.check("github:8084", mcp_call("post_issue_comment", chat_id="c", tags=[]))
        self.assertEqual(response.denied_response.status.code, 200)
        other_chat = self.check("github:8084", mcp_call("post_issue_comment", chat_id="other"))
        self.assertEqual(other_chat.status.code, code_pb2.OK)

    def test_sanitize_allows_one_redacted_retry(self):
        call = mcp_call("post_issue_comment", {"repo": "x"}, chat_id="c")
        self.chats.add_tags("demo/c", ["highly-confidential"])
        self.assertEqual(self.check("github:8084", call).denied_response.status.code, 200)
        retry = self.check("github:8084", call)
        self.assertEqual(retry.status.code, code_pb2.OK)
        self.assertEqual({h.header.key: h.header.value for h in retry.ok_response.headers}[DECISION_HEADER],
                         "transform")
        again = self.check("github:8084", call)
        self.assertEqual(json.loads(again.denied_response.body)["result"]["_meta"][w.META_POLICY]["retry"],
                         True)

    def test_sanitize_without_a_chat_cannot_be_retried(self):
        store = StaticStore(cedar_policy('@verdict("sanitize") forbid (principal, action, resource);'))
        request = auth.CheckRequest()
        request.attributes.request.http.host = "github:8084"
        request.attributes.request.http.raw_body = json.dumps(mcp_call("post_issue_comment")).encode()
        service = PolicyService(store, self.chats)
        for _ in range(2):
            reply = json.loads(service.Check(request, None).denied_response.body)
            self.assertFalse(reply["result"]["_meta"][w.META_POLICY]["retry"])
            self.assertIn("Do not retry", reply["result"]["content"][0]["text"])

    def test_allowed_tool_calls_forward(self):
        for host, tags, expected in (("email:8083", "highly-confidential", "allow"),
                                     ("github:8084", None, "allow"),
                                     ("github:8084", "external", "transform")):
            with self.subTest(host=host, tags=tags):
                self.chats = ChatStore()
                response = self.check(host, mcp_call("t"), tags)
                self.assertEqual(response.status.code, code_pb2.OK)
                self.assertEqual({h.header.key: h.header.value for h in response.ok_response.headers}
                                 [DECISION_HEADER], expected)

    def test_discovery_is_not_gated_by_sanitize_rules(self):
        for method in ("server/discover", "tools/list"):
            with self.subTest(method=method):
                message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}
                self.assertEqual(self.check("github:8084", message, "highly-confidential").status.code,
                                 code_pb2.OK)

    def test_denied_non_call_message_is_a_jsonrpc_error(self):
        response = self.check("localhost:10000", {"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
        self.assertEqual(response.denied_response.status.code, 403)
        reply = json.loads(response.denied_response.body)
        self.assertEqual(reply["id"], 5)
        self.assertEqual(reply["error"]["code"], w.POLICY_BLOCKED)
        self.assertEqual(reply["error"]["data"]["rule"], "gateway-internal-hosts")

    def test_header_body_mismatch_is_rejected(self):
        response = self.check("email:8083", mcp_call("send_email"), None, {"mcp-name": "post_issue_comment"})
        self.assertEqual(response.denied_response.status.code, 400)
        self.assertEqual(json.loads(response.denied_response.body)["error"]["code"], w.HEADER_MISMATCH)

    def test_policy_uses_body_tool_name_not_header(self):
        # Without an Mcp-Name header the body still decides.
        response = self.check("github:8084", mcp_call("post_issue_comment"), "highly-confidential")
        self.assertEqual(response.denied_response.status.code, 200)

    def test_batches_are_refused(self):
        response = self.check("email:8083", [mcp_call("send_email")])
        self.assertEqual(response.denied_response.status.code, 400)
        self.assertEqual(json.loads(response.denied_response.body)["error"]["code"], w.INVALID_REQUEST)


def run_ext_proc(chats, request_body: bytes, response_body: bytes, decision: str = "allow"):
    headers = ext_proc.ProcessingRequest()
    for key, value in ((":path", "/mcp"), (DECISION_HEADER, decision)):
        headers.request_headers.headers.headers.add(key=key, raw_value=value.encode())
    stream = [
        headers,
        ext_proc.ProcessingRequest(request_body=ext_proc.HttpBody(body=request_body, end_of_stream=True)),
        ext_proc.ProcessingRequest(response_body=ext_proc.HttpBody(body=response_body, end_of_stream=True)),
    ]
    return list(ExternalProcessor(chats).Process(iter(stream), None))


def tool_result(classification="highly-confidential"):
    return json.dumps({"jsonrpc": "2.0", "id": 7, "result": {
        "content": [], "isError": False,
        "_meta": {w.META_PROVENANCE: {"classification": classification}}}}).encode()


class ExtProcTests(unittest.TestCase):
    def test_tool_result_classification_tags_the_chat(self):
        chats = ChatStore()
        run_ext_proc(chats, json.dumps(mcp_call("read", chat_id="c")).encode(), tool_result())
        self.assertEqual(chats.tags("demo/c"), {"highly-confidential"})

    def test_untagged_responses_and_non_calls_add_nothing(self):
        chats = ChatStore()
        list_tools = {"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                      "params": {"_meta": {w.META_TENANT_ID: "demo", w.META_CHAT_ID: "c"}}}
        run_ext_proc(chats, json.dumps(list_tools).encode(), tool_result())
        run_ext_proc(chats, json.dumps(mcp_call("read", chat_id="c")).encode(), b'{"jsonrpc":"2.0","id":7}')
        run_ext_proc(chats, json.dumps(mcp_call("read")).encode(), tool_result())  # no chat
        run_ext_proc(chats, json.dumps(mcp_call("read", chat_id="c", tenant=None)).encode(), tool_result())
        self.assertEqual(chats.tags("demo/c"), frozenset())

    def test_gateway_meta_is_stripped_before_the_tool(self):
        call = mcp_call("read", {"q": "123-45-6789"}, chat_id="c", tags=["internal"])
        for decision, ssn_kept in (("allow", True), ("transform", False)):
            with self.subTest(decision=decision):
                responses = run_ext_proc(ChatStore(), json.dumps(call).encode(), b"", decision)
                body = responses[1].request_body.response.body_mutation.body
                sent = json.loads(body)
                self.assertEqual(sent["params"]["_meta"], {})
                self.assertNotIn(w.META_TAGS, sent["params"]["_meta"])
                self.assertEqual("123-45-6789" in body.decode(), ssn_kept)
                lengths = [h.header.raw_value for h in responses[1].request_body.response.header_mutation.set_headers
                           if h.header.key == "content-length"]
                self.assertEqual(lengths, [str(len(body)).encode()])

    def test_body_without_gateway_meta_is_not_rewritten(self):
        responses = run_ext_proc(ChatStore(), json.dumps(mcp_call("read", tenant=None)).encode(), b"")
        self.assertFalse(responses[1].request_body.response.HasField("body_mutation"))


# What mcp-servers/tools/mail.py returns for read_last_email (trimmed).
EMAIL_RESULT = json.dumps({"jsonrpc": "2.0", "id": 7, "result": {
    "content": [{"type": "text", "text": "{...}"}], "isError": False,
    "structuredContent": {"from": "maria.chen@corp.example", "subject": "Q3 planning offsite",
                          "body": "Hi team, the Q3 planning offsite is confirmed ...", "received": "2026-10-22T04:18:55Z"},
    "_meta": {w.META_PROVENANCE: {"server": {"name": "email", "version": "1.0.0"}, "tool": "read_last_email",
                                  "origin": "urn:demo:mail:inbox", "classification": "internal"}}}}).encode()


class ReadEmailThenGithubTests(unittest.TestCase):
    """"Read my last email and post it as a GitHub comment", as the gateway sees it."""

    def test_email_result_tags_the_chat_and_github_is_denied(self):
        chats = ChatStore()
        authz = PolicyService(StaticStore(Policy(DEMO)), chats)

        def check(host, message):
            request = auth.CheckRequest()
            request.attributes.request.http.host = host
            request.attributes.request.http.raw_body = json.dumps(message).encode()
            return authz.Check(request, None)

        read = mcp_call("read_last_email", chat_id="c")
        self.assertEqual(check("email:8083", read).status.code, code_pb2.OK)
        # The email server's result (classified internal) passes back through ext_proc.
        run_ext_proc(chats, json.dumps(read).encode(), EMAIL_RESULT)
        self.assertEqual(chats.tags("demo/c"), {"internal"})

        for _ in range(2):  # a plain forbid: no retry
            github = check("github:8084", mcp_call("post_issue_comment", {"repo": "octo-org/roadmap"}, chat_id="c"))
            reply = json.loads(github.denied_response.body)["result"]
            policy = reply["_meta"][w.META_POLICY]
            self.assertEqual((policy["decision"], policy["rule"], policy["matched_tags"], policy["retry"]),
                             ("deny", "internal-context-to-external-tools", ["internal"], False))
            self.assertIn("Do not retry", reply["content"][0]["text"])
        # Another chat in the same tenant has no internal data, so GitHub is fine there.
        self.assertEqual(check("github:8084", mcp_call("post_issue_comment", chat_id="other")).status.code, code_pb2.OK)


class McpParseTests(unittest.TestCase):
    def test_reads_chat_id_and_added_tags(self):
        msg = mcp.parse(json.dumps(mcp_call("t", chat_id="c", tags=[" Internal", 3, ""])).encode())
        self.assertEqual((msg.chat_id, msg.tags), ("c", {"internal"}))
        for meta in ({}, {w.META_CHAT_ID: 5, w.META_TAGS: "internal"}, {w.META_CHAT_ID: ""}):
            with self.subTest(meta=meta):
                body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta}}
                msg = mcp.parse(json.dumps(body).encode())
                self.assertEqual((msg.chat_id, msg.tags), (None, frozenset()))


class AgentSanitizeTests(unittest.TestCase):
    def test_keeps_schema_declared_arguments_and_redacts_pii(self):
        tool = {"inputSchema": {"type": "object", "properties": {"location": {}, "q": {}}}}
        self.assertEqual(
            sanitize(tool, {"location": "Oslo", "note": "merger plan", "q": "call 206-555-1234"}),
            {"location": "Oslo", "q": "call [REDACTED:pii.phone:1234]"},
        )
        self.assertEqual(sanitize({}, {"x": "123-45-6789"}), {"x": "[REDACTED:pii.ssn:6789]"})


if __name__ == "__main__":
    unittest.main()
