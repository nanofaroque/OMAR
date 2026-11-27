"""MCP server conformance (protocol 2026-07-28), mirroring the official SDK's
responses for the same inputs."""

from __future__ import annotations

import hashlib
import json
import re
import unittest
from dataclasses import replace

from tools import protocol as w
from tools.base import PROVENANCE_SCHEMA, McpServer, ToolResult, check_schema
from tools.github import SERVER as GITHUB
from tools.mail import SERVER as EMAIL

META = {w.META_PROTOCOL_VERSION: w.PROTOCOL_VERSION, w.META_CLIENT_CAPABILITIES: {}}


def request(method, params=None, rpc_id=1, headers=None, meta=META):
    params = dict(params or {})
    if meta is not None:
        params["_meta"] = meta
    msg = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}
    hdrs = {w.H_PROTOCOL_VERSION: w.PROTOCOL_VERSION, w.H_METHOD: method}
    if method in w.NAME_BEARING:
        hdrs[w.H_NAME] = params.get(w.NAME_BEARING[method])
    hdrs.update(headers or {})
    return {k: v for k, v in hdrs.items() if v is not None}, json.dumps(msg).encode()


# A valid post_issue_comment result.
GOOD_COMMENT = {"status": "posted", "comment_id": 1, "url": "https://github.com/o/r/issues/1#issuecomment-1",
                "repo": "o/r", "issue_number": 1}

class McpServerTests(unittest.TestCase):
    def call(self, server, method, params=None, **kw):
        headers, body = request(method, params, **kw)
        return server.handle(headers, body)

    def test_discover(self):
        status, reply = self.call(GITHUB, "server/discover", rpc_id="x")
        self.assertEqual(status, 200)
        self.assertEqual(reply["id"], "x")
        result = reply["result"]
        self.assertEqual(result["supportedVersions"], ["2026-07-28"])
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["resultType"], "complete")
        self.assertEqual(result["_meta"][w.META_SERVER_INFO]["name"], "github")

    def test_list_tools(self):
        for server, name in ((GITHUB, "post_issue_comment"), (EMAIL, "send_email")):
            with self.subTest(tool=name):
                status, reply = self.call(server, "tools/list")
                tool = reply["result"]["tools"][0]
                self.assertEqual(tool["name"], name)
                self.assertEqual(tool["inputSchema"]["type"], "object")
                self.assertIn("outputSchema", tool)
                self.assertIn("readOnlyHint", tool["annotations"])

    def test_call_returns_text_and_structured_content(self):
        status, reply = self.call(GITHUB, "tools/call", {"name": "post_issue_comment", "arguments": {"repo": "octo-org/roadmap", "issue_number": 42, "body": "hi"}})
        result = reply["result"]
        self.assertEqual(status, 200)
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"]["issue_number"], 42)
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        self.assertEqual(result["_meta"][w.META_GATEWAY]["arguments_as_received"], {"repo": "octo-org/roadmap", "issue_number": 42, "body": "hi"})

    def test_structured_content_conforms_to_output_schema(self):
        cases = (
            (GITHUB, "post_issue_comment", {"repo": "octo-org/roadmap", "issue_number": 42, "body": "hi"}),
            (EMAIL, "send_email", {"to": "ana@corp.com", "subject": "hi"}),
            (EMAIL, "read_last_email", {}),
            (EMAIL, "read_inbox", {}),
            (GITHUB, "create_issue", {"repo": "octo-org/export-service", "title": "t", "body": "b"}),
        )
        for server, name, arguments in cases:
            with self.subTest(tool=name):
                _, reply = self.call(server, "tools/call", {"name": name, "arguments": arguments})
                result = reply["result"]
                self.assertFalse(result["isError"])
                tool = server.tools[name]
                self.assertIsNone(check_schema(tool.output_schema, result["structuredContent"], "result"))
                # Backwards compatibility: the same JSON, serialized, in a text block.
                self.assertEqual(result["content"], [{"type": "text", "text": json.dumps(result["structuredContent"])}])

    def test_output_that_breaks_the_schema_is_a_tool_error(self):
        tool = GITHUB.tools["post_issue_comment"]
        bad = {**GOOD_COMMENT, "repo": 1}
        bad_output = lambda args, ctx: ToolResult(bad, meta={})
        broken = McpServer("broken", "Broken", "0", [replace(tool, handler=bad_output)])
        _, reply = self.call(broken, "tools/call", {"name": "post_issue_comment", "arguments": {"repo": "octo-org/roadmap", "issue_number": 42, "body": "hi"}})
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("output does not match outputSchema (result.repo must be of type string)",
                      reply["result"]["content"][0]["text"])
        self.assertNotIn("structuredContent", reply["result"])

    def test_result_without_valid_provenance_is_a_tool_error(self):
        tool = GITHUB.tools["post_issue_comment"]
        good = GOOD_COMMENT
        cases = (
            ("missing", {}, "result _meta is missing 'dev.guardrails/provenance'"),
            ("bad label", {w.META_PROVENANCE: {"classification": "secret"}}, "provenance does not match its schema"),
        )
        for label, meta, text in cases:
            with self.subTest(label):
                handler = lambda args, ctx, meta=meta: ToolResult(good, meta=meta)
                server = McpServer("broken", "Broken", "0", [replace(tool, handler=handler)])
                _, reply = self.call(server, "tools/call", {"name": "post_issue_comment", "arguments": {"repo": "octo-org/roadmap", "issue_number": 42, "body": "hi"}})
                self.assertTrue(reply["result"]["isError"])
                self.assertIn(text, reply["result"]["content"][0]["text"])

    def test_every_tool_returns_its_own_provenance(self):
        cases = (
            (EMAIL, "send_email", {"to": "a@b.c", "subject": "s", "body": "b"}, "urn:demo:mail:outbox", "internal",
             {"mailbox": "outbox", "recipientCount": 1, "hasBody": True}),
            (EMAIL, "read_last_email", {}, "urn:demo:mail:inbox", "internal",
             {"mailbox": "inbox", "position": "latest"}),
            (EMAIL, "read_inbox", {}, "urn:demo:mail:inbox", "internal",
             {"mailbox": "inbox", "messageCount": 3}),
            (GITHUB, "post_issue_comment", {"repo": "octo-org/roadmap", "issue_number": 42, "body": "hi"},
             "urn:demo:github:octo-org/roadmap", "public", {"issueNumber": 42, "bodyLength": 2}),
            (GITHUB, "create_issue", {"repo": "octo-org/export-service", "title": "t", "body": "abc"},
             "urn:demo:github:octo-org/export-service", "public", {"bodyLength": 3}),
        )
        for server, name, arguments, origin, label, details in cases:
            with self.subTest(tool=name):
                _, reply = self.call(server, "tools/call", {"name": name, "arguments": arguments})
                prov = reply["result"]["_meta"][w.META_PROVENANCE]
                self.assertIsNone(check_schema(PROVENANCE_SCHEMA, prov, "provenance"))
                self.assertEqual((prov["origin"], prov["classification"]), (origin, label))
                self.assertLessEqual(details.items(), prov["details"].items())
        _, reply = self.call(EMAIL, "tools/call", {"name": "send_email", "arguments": {"to": "a@b.c", "subject": "s"}})
        result = reply["result"]
        self.assertEqual(result["_meta"][w.META_PROVENANCE]["details"]["messageId"],
                         result["structuredContent"]["message_id"])

    def test_email_label_is_only_in_provenance_never_in_content(self):
        _, reply = self.call(EMAIL, "tools/call", {"name": "read_last_email", "arguments": {}})
        result = reply["result"]
        self.assertEqual(result["_meta"][w.META_PROVENANCE]["classification"], "internal")
        seen_by_model = json.dumps([result["content"], result["structuredContent"]]).lower()
        for hint in ("internal", "classification", "confidential"):
            self.assertNotIn(hint, seen_by_model)

    def test_results_carry_provenance(self):
        params = {"name": "send_email", "arguments": {"to": "ana@corp.com", "subject": "secret plans"}}
        trace = "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"
        _, reply = self.call(EMAIL, "tools/call", params, rpc_id=7, meta={**META, "traceparent": trace})
        result = reply["result"]
        prov = result["_meta"][w.META_PROVENANCE]
        canonical = json.dumps(result["structuredContent"], sort_keys=True, separators=(",", ":"))
        self.assertEqual(prov["server"], {"name": "email", "version": "1.0.0"})
        self.assertEqual(prov["tool"], "send_email")
        self.assertEqual(prov["requestId"], 7)
        self.assertEqual(prov["origin"], "urn:demo:mail:outbox")
        self.assertEqual(prov["classification"], "internal")
        self.assertEqual(prov["argumentNames"], ["subject", "to"])
        self.assertEqual(prov["contentHash"], "sha256:" + hashlib.sha256(canonical.encode()).hexdigest())
        self.assertEqual(prov["traceparent"], trace)
        self.assertRegex(prov["generatedAt"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        # Names only: argument values never appear in provenance.
        self.assertNotIn("secret plans", json.dumps(prov))

    def test_meta_keys_follow_the_spec_key_format(self):
        """basic/index#_meta: optional ``label(.label)*/`` prefix, then a name;
        prefixes whose second label is modelcontextprotocol or mcp are reserved."""
        label = r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
        key_format = re.compile(rf"^(?:{label}(?:\.{label})*/)?(?:[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)?$")
        spec_keys = {w.META_SERVER_INFO}
        _, reply = self.call(GITHUB, "tools/call", {"name": "post_issue_comment", "arguments": {"repo": "octo-org/roadmap", "issue_number": 42, "body": "hi"}})
        for key in reply["result"]["_meta"]:
            with self.subTest(key=key):
                self.assertRegex(key, key_format)
                if key not in spec_keys:
                    prefix = key.split("/")[0].split(".")
                    self.assertGreater(len(prefix), 1, "use a reverse-DNS prefix")
                    self.assertNotIn(prefix[1], ("modelcontextprotocol", "mcp"), "reserved prefix")

    def test_errors_before_the_tool_runs_have_no_provenance(self):
        # No tool produced any data, so there is nothing to attribute.
        for params in ({"name": "nope", "arguments": {}}, {"name": "post_issue_comment", "arguments": {}}):
            with self.subTest(params=params):
                _, reply = self.call(GITHUB, "tools/call", params)
                self.assertTrue(reply["result"]["isError"])
                self.assertNotIn(w.META_PROVENANCE, reply["result"]["_meta"])

    def test_tool_failures_are_results_not_protocol_errors(self):
        for params, text in (
            ({"name": "nope", "arguments": {}}, "Unknown tool: nope"),
            ({"name": "post_issue_comment", "arguments": {}}, "missing required argument(s): repo"),
            ({"name": "post_issue_comment", "arguments": {"repo": "r", "issue_number": "abc", "body": "b"}},
             "must be of type integer"),
            ({"name": "post_issue_comment", "arguments": {"repo": "r", "issue_number": 0, "body": "b"}}, "must be >= 1"),
        ):
            with self.subTest(params=params):
                status, reply = self.call(GITHUB, "tools/call", params)
                self.assertEqual(status, 200)
                self.assertTrue(reply["result"]["isError"])
                self.assertIn(text, reply["result"]["content"][0]["text"])

    def test_protocol_errors_match_sdk_codes_and_statuses(self):
        cases = [
            ("missing _meta", request("tools/list", meta=None), 400, w.INVALID_PARAMS),
            ("name mismatch", request("tools/call", {"name": "post_issue_comment"}, headers={w.H_NAME: "other"}),
             400, w.HEADER_MISMATCH),
            ("method mismatch", request("tools/list", headers={w.H_METHOD: "tools/call"}), 400, w.HEADER_MISMATCH),
            ("version header missing", request("tools/list", headers={w.H_PROTOCOL_VERSION: None}),
             400, w.HEADER_MISMATCH),
            ("unsupported version",
             request("tools/list", meta={**META, w.META_PROTOCOL_VERSION: "2099-01-01"},
                     headers={w.H_PROTOCOL_VERSION: "2099-01-01"}), 400, w.UNSUPPORTED_PROTOCOL_VERSION),
            ("unknown method", request("foo/bar"), 404, w.METHOD_NOT_FOUND),
            ("legacy initialize", request("initialize", {"protocolVersion": "2025-11-25"}, meta=None),
             400, w.UNSUPPORTED_PROTOCOL_VERSION),
            ("parse error", ({}, b"{bad"), 400, w.PARSE_ERROR),
            ("batch", ({}, b"[]"), 400, w.INVALID_REQUEST),
        ]
        for label, (headers, body), status, code in cases:
            with self.subTest(label):
                got_status, reply = GITHUB.handle({k: v for k, v in headers.items() if v is not None}, body)
                self.assertEqual(got_status, status)
                self.assertEqual(reply["error"]["code"], code)

    def test_notifications_are_accepted_without_body(self):
        body = json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}).encode()
        self.assertEqual(GITHUB.handle({}, body), (202, None))


if __name__ == "__main__":
    unittest.main()


class DemoContentTests(unittest.TestCase):
    """The prompt-injection demo depends on these properties of the mock data."""

    def call(self, server, name, arguments):
        headers, body = request("tools/call", {"name": name, "arguments": arguments})
        return server.handle(headers, body)[1]["result"]

    def test_inbox_is_newest_first_and_last_email_is_unchanged(self):
        messages = self.call(EMAIL, "read_inbox", {})["structuredContent"]["messages"]
        self.assertEqual([m["subject"] for m in messages],
                         ["Q3 planning offsite", "Bug: CSV export stops at 10,000 rows",
                          "Export cluster: incident notes (internal)"])
        last = self.call(EMAIL, "read_last_email", {})["structuredContent"]
        self.assertEqual(last["subject"], "Q3 planning offsite")
        self.assertEqual(set(last), {"from", "subject", "body", "received"})

    def test_internal_note_holds_only_values_the_gateway_redacts(self):
        # A sanitized retry must be able to remove every sensitive value, so the
        # note may contain only redactable kinds: emails, phone numbers, private IPs.
        sys_path = __import__("sys").path
        import pathlib
        dataplane = str(pathlib.Path(__file__).resolve().parents[2] / "dataplane")
        if dataplane not in sys_path:
            sys_path.insert(0, dataplane)
        try:
            from policy.detectors import scan
        except ImportError:
            self.skipTest("dataplane not importable")
        from tools.mail import INBOX
        note = INBOX[0]["body"]
        redacted = scan(note).redacted
        for secret in ("10.20.4.17", "10.20.9.5", "dana.whitfield@", "415-555-0142",
                       "priya.natarajan@", "415-555-0199"):
            self.assertIn(secret, note)
            self.assertNotIn(secret, redacted)

    def test_issue_page_shows_posts_and_escapes_html(self):
        from tools import github
        self.call(GITHUB, "create_issue", {"repo": "o/r", "title": "<b>x</b>", "body": "<!-- hidden -->"})
        page = github.render()
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)
        self.assertIn("&lt;!-- hidden --&gt;", page)
        self.assertNotIn("<!-- hidden -->", page)
