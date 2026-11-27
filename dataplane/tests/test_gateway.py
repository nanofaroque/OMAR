"""Opt-in integration tests: GATEWAY=http://localhost:10000 python -m unittest discover -s tests.

They create a throwaway tenant through the control plane (CONTROLPLANE,
default http://localhost:8090) holding the baseline and example policies, and
also exercise the seeded ``demo`` tenant.
"""

from __future__ import annotations

import json
import os
import unittest
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import mcpwire as w
from agent.mcp_client import McpClient, McpError

COMMENT = {"repo": "octo-org/roadmap", "issue_number": 42, "body": "Status update"}
SERVERS = {
    "email": ("http://email:8083/mcp", "send_email", {"to": "a@b.com", "subject": "hi"}),
    "github": ("http://github:8084/mcp", "post_issue_comment", COMMENT),
}


PAP_DIR = Path(__file__).resolve().parents[2] / "controlplane" / "pap"
POLICY_FILES = [PAP_DIR / "seed" / "demo" / "baseline.cedar", *sorted((PAP_DIR / "examples").glob("*.cedar"))]


def controlplane(method: str, path: str, body: dict | None = None) -> dict | None:
    request = Request(os.environ.get("CONTROLPLANE", "http://localhost:8090").rstrip("/") + path, method=method,
                      data=json.dumps(body).encode() if body is not None else None,
                      headers={"content-type": "application/json"})
    with urlopen(request, timeout=10) as response:
        raw = response.read()
        return json.loads(raw) if raw else None


@unittest.skipUnless(os.environ.get("GATEWAY"), "requires a running Envoy stack and GATEWAY")
class GatewayTests(unittest.TestCase):
    """Runs in a fresh tenant with the baseline and example policies
    (sanitize on highly-confidential and internal, transform on external)."""

    @classmethod
    def setUpClass(cls):
        cls.tenant = f"e2e-{uuid.uuid4().hex[:8]}"
        cls.policy_ids = [
            controlplane("POST", f"/v1/tenants/{cls.tenant}/policies", {"name": f.stem, "cedar": f.read_text()})["id"]
            for f in POLICY_FILES
        ]

    @classmethod
    def tearDownClass(cls):
        for policy_id in cls.policy_ids:
            controlplane("DELETE", f"/v1/tenants/{cls.tenant}/policies/{policy_id}")

    def client(self, name, chat_id=None, tenant=None):
        """A client in its own new chat unless ``chat_id`` names one."""
        return McpClient(name, SERVERS[name][0], os.environ["GATEWAY"], chat_id=chat_id or str(uuid.uuid4()),
                         tenant_id=tenant or self.tenant)

    def call(self, name, tags=(), arguments=None, chat_id=None):
        url, tool, default_args = SERVERS[name]
        return self.client(name, chat_id).call_tool(
            tool, default_args if arguments is None else arguments, list(tags))

    def raw(self, host, body, headers=None):
        request = Request(
            os.environ["GATEWAY"].rstrip("/") + "/mcp",
            data=body if isinstance(body, bytes) else json.dumps(body).encode(),
            headers={"content-type": "application/json", "host": host, **(headers or {})},
        )
        try:
            with urlopen(request, timeout=20) as response:
                return response.status, json.load(response)
        except HTTPError as err:
            with err:
                return err.code, json.loads(err.read() or b"null")

    # -- the policy --

    def test_highly_confidential_tool_calls_need_sanitizing_for_github(self):
        result = self.call("github", ["Highly-Confidential"])
        self.assertTrue(result["isError"])
        policy = result["_meta"][w.META_POLICY]
        self.assertEqual(policy["decision"], "sanitize")
        self.assertEqual(policy["rule"], "confidential-context-to-external-tools")
        self.assertEqual(policy["tool"], "post_issue_comment")
        self.assertEqual(policy["matched_tags"], ["highly-confidential"])

    def test_requests_without_a_known_tenant_are_denied(self):
        for tenant, rule in ((None, "no-tenant"), ("no-such-tenant", "no-permit")):
            with self.subTest(tenant=tenant):
                client = McpClient("github", SERVERS["github"][0], os.environ["GATEWAY"], tenant_id=tenant)
                result = client.call_tool("post_issue_comment", SERVERS["github"][2])
                self.assertTrue(result["isError"])
                self.assertEqual(result["_meta"][w.META_POLICY]["rule"], rule)

    def test_highly_confidential_passes_to_email(self):
        result = self.call("email", ["highly-confidential"])
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"]["status"], "queued")
        self.assertEqual(result["_meta"][w.META_GATEWAY]["decision"], "allow")

    def test_demo_tenant_reading_email_denies_github_comment(self):
        """The simple case, with the seeded demo policies: read email, summarize, post to GitHub.
        The email is internal, so it may not go to an external service."""
        chat = str(uuid.uuid4())
        email = self.client("email", chat, "demo").call_tool("read_last_email", {})
        self.assertEqual(email["_meta"][w.META_PROVENANCE]["classification"], "internal")
        args = {"repo": "octo-org/roadmap", "issue_number": 42, "body": "Summary: Q3 offsite in Oslo next Tuesday."}
        for _ in range(2):  # a plain forbid: no retry either
            result = self.client("github", chat, "demo").call_tool("post_issue_comment", args)
            self.assertTrue(result["isError"])
            policy = result["_meta"][w.META_POLICY]
            self.assertEqual((policy["decision"], policy["rule"], policy["matched_tags"], policy["retry"]),
                             ("deny", "internal-context-to-external-tools", ["internal"], False))
        # Without internal data in the chat, the comment is posted.
        fresh = self.client("github", None, "demo").call_tool("post_issue_comment", args)
        self.assertEqual(fresh["structuredContent"]["status"], "posted")

    def test_example_sanitize_policy_allows_one_redacted_retry(self):
        chat = str(uuid.uuid4())
        self.client("email", chat).call_tool("read_last_email", {})
        github = self.call("github", chat_id=chat)
        policy = github["_meta"][w.META_POLICY]
        self.assertEqual((policy["decision"], policy["rule"], policy["matched_tags"]),
                         ("sanitize", "internal-context-sanitize", ["internal"]))
        self.assertFalse(self.call("github", chat_id=chat)["isError"])  # the one redacted retry

    def test_untagged_calls_pass_to_every_tool(self):
        for name in SERVERS:
            with self.subTest(name=name):
                result = self.call(name)
                self.assertFalse(result["isError"])
                self.assertEqual(result["_meta"][w.META_GATEWAY]["decision"], "allow")

    def test_sanitized_retry_is_forwarded_redacted_once(self):
        chat = str(uuid.uuid4())
        blocked = self.call("github", ["highly-confidential"], {**COMMENT, "note": "x"}, chat)
        self.assertTrue(blocked["_meta"][w.META_POLICY]["retry"])
        result = self.call("github", [], {**COMMENT, "contact": "ana@corp.com"}, chat)
        self.assertFalse(result["isError"])
        gateway = result["_meta"][w.META_GATEWAY]
        self.assertEqual(gateway["decision"], "transform")
        self.assertEqual(gateway["arguments_as_received"],
                         {**COMMENT, "contact": "[REDACTED:pii.email@corp.com]"})
        # The chat is still tagged: the next call is blocked again.
        self.assertTrue(self.call("github", [], COMMENT, chat)["isError"])

    def test_discovery_works_with_any_tags(self):
        for name in SERVERS:
            with self.subTest(name=name):
                client = self.client(name)
                self.assertEqual(client.request("server/discover", tags=["highly-confidential"])
                                 ["supportedVersions"], [w.PROTOCOL_VERSION])
                tools = client.request("tools/list", tags=["highly-confidential"])["tools"]
                self.assertEqual(tools[0]["name"], SERVERS[name][1])

    # -- transform (gateway redaction) --

    def test_external_redacts_tool_arguments(self):
        result = self.call("github", ["external"], {**COMMENT, "ssn": "123-45-6789", "contact": "ana@corp.com"})
        gateway = result["_meta"][w.META_GATEWAY]
        self.assertEqual(gateway["decision"], "transform")
        self.assertEqual(gateway["redactions"], 2)
        self.assertEqual(gateway["arguments_as_received"]["ssn"], "[REDACTED:pii.ssn:6789]")
        self.assertEqual(gateway["arguments_as_received"]["contact"], "[REDACTED:pii.email@corp.com]")
        self.assertFalse(result["isError"])

    def test_external_redacts_large_arguments(self):
        result = self.call("github", ["external"], {**COMMENT, "padding": "x" * 66000, "ssn": "123-45-6789"})
        self.assertEqual(result["_meta"][w.META_GATEWAY]["arguments_as_received"]["ssn"],
                         "[REDACTED:pii.ssn:6789]")

    def test_non_external_forwards_unchanged(self):
        arguments = {**COMMENT, "ssn": "123-45-6789", "note": "TOP SECRET plan"}
        for tags in ([], ["public"], ["not-external"]):
            with self.subTest(tags=tags):
                gateway = self.call("github", tags, arguments)["_meta"][w.META_GATEWAY]
                self.assertEqual(gateway["decision"], "allow")
                self.assertEqual(gateway["arguments_as_received"], arguments)

    def test_caller_cannot_spoof_decision_headers(self):
        status, reply = self.raw("github:8084", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "post_issue_comment", "arguments": COMMENT,
                       "_meta": {w.META_PROTOCOL_VERSION: w.PROTOCOL_VERSION, w.META_CLIENT_CAPABILITIES: {},
                                 w.META_TENANT_ID: "demo"}},
        }, {w.H_PROTOCOL_VERSION: w.PROTOCOL_VERSION, w.H_METHOD: "tools/call", w.H_NAME: "post_issue_comment",
            "tags": "external", "x-sensitivity-decision": "transform", "x-sensitivity-redactions": "9"})
        self.assertEqual(status, 200)
        self.assertEqual(reply["result"]["_meta"][w.META_GATEWAY]["decision"], "allow")
        self.assertEqual(reply["result"]["_meta"][w.META_GATEWAY]["redactions"], 0)

    # -- protocol edges --

    def test_header_body_mismatch_rejected_at_gateway(self):
        status, reply = self.raw("github:8084", {
            "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "post_issue_comment"},
        }, {w.H_METHOD: "tools/call", w.H_NAME: "send_email", "tags": "highly-confidential"})
        self.assertEqual(status, 400)
        self.assertEqual(reply["error"]["code"], w.HEADER_MISMATCH)

    def test_batches_rejected_at_gateway(self):
        status, reply = self.raw("github:8084", [{"jsonrpc": "2.0", "id": 1, "method": "tools/call"}])
        self.assertEqual(status, 400)
        self.assertEqual(reply["error"]["code"], w.INVALID_REQUEST)

    def test_gateway_internal_hosts_are_denied(self):
        client = McpClient("self", "http://localhost:10000/mcp", os.environ["GATEWAY"], tenant_id="demo")
        with self.assertRaises(McpError) as ctx:
            client.request("tools/list")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, w.POLICY_BLOCKED)
        status, body = self.raw("controlplane:8090", {"not": "mcp"}, {"tenant-id": "demo"})
        self.assertEqual((status, body["decision"]), (403, "deny"))



@unittest.skipUnless(os.environ.get("GATEWAY"), "requires a running Envoy stack and GATEWAY")
class OpenAiRouteTests(unittest.TestCase):
    """The LLM route: Host *:443 -> Envoy-originated TLS. Needs internet, not a key."""

    def test_openai_is_reached_over_tls_through_the_gateway(self):
        request = Request(os.environ["GATEWAY"].rstrip("/") + "/v1/models",
                          headers={"host": "api.openai.com:443", "tenant-id": "demo", "chat-id": str(uuid.uuid4())})
        with self.assertRaises(HTTPError) as ctx:
            urlopen(request, timeout=20)
        with ctx.exception as err:
            body = json.loads(err.read())
        # 401 from OpenAI itself (no key sent): TLS, SNI and certificate checks all passed.
        self.assertEqual(err.code, 401)
        self.assertEqual(body["error"]["type"], "invalid_request_error")
