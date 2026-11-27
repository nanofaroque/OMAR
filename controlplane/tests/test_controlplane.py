"""Control plane (PAP) tests: python -m unittest discover -s controlplane/tests -t ."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from controlplane.pap.store import Conflict, NotFound, PolicyStore
from controlplane.server import make_handler

SEED = Path(__file__).resolve().parents[1] / "pap" / "seed"
BASELINE = "permit (principal, action, resource);"
SANITIZE = """@verdict("sanitize")
forbid (principal, action == Action::"call_tool", resource)
when { principal.tags.contains("internal") && resource.service == "github" };"""


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.store = PolicyStore()

    def test_create_get_list_delete(self):
        created = self.store.create("acme", "no-internal-to-github", SANITIZE, "why")
        self.assertTrue(created.id.startswith("pol-"))
        self.assertEqual((created.effect, created.verdict), ("forbid", "sanitize"))
        self.assertEqual(self.store.get("acme", created.id), created)
        self.store.create("acme", "baseline", BASELINE)
        self.assertEqual({p.name for p in self.store.list("acme")}, {"baseline", "no-internal-to-github"})
        self.store.delete("acme", created.id)
        self.assertEqual([p.name for p in self.store.list("acme")], ["baseline"])
        with self.assertRaises(NotFound):
            self.store.get("acme", created.id)
        with self.assertRaises(NotFound):
            self.store.delete("acme", created.id)

    def test_tenants_are_isolated(self):
        created = self.store.create("acme", "baseline", BASELINE)
        self.store.create("globex", "baseline", BASELINE)  # same name, other tenant: fine
        self.assertEqual(len(self.store.list("globex")), 1)
        self.assertEqual(self.store.list("initech"), [])
        with self.assertRaises(NotFound):
            self.store.get("globex", created.id)
        with self.assertRaises(NotFound):
            self.store.delete("globex", created.id)

    def test_names_are_unique_per_tenant(self):
        self.store.create("acme", "baseline", BASELINE)
        with self.assertRaises(Conflict):
            self.store.create("acme", "baseline", BASELINE)

    def test_verdict_defaults_follow_the_effect(self):
        self.assertEqual(self.store.create("a", "p", BASELINE).verdict, "allow")
        self.assertEqual(self.store.create("a", "f", "forbid (principal, action, resource);").verdict, "deny")

    def test_rejects_invalid_policies(self):
        for name, cedar, problem in (
            ("p", "permit (principal", "does not parse"),
            ("p", BASELINE + BASELINE, "exactly one static policy"),
            ("p", "permit (principal == ?principal, action, resource);", "exactly one static policy"),
            ("p", '@verdict("sanitize") permit (principal, action, resource);', "@verdict on a permit"),
            ("p", '@verdict("transform") forbid (principal, action, resource);', "@verdict on a forbid"),
            ("p", 'permit (principal, action, resource) when { principal.tag.contains("x") };', "schema"),
            ("p", 'permit (principal, action == Action::"delete", resource);', "schema"),
            ("p", "", "non-empty"),
            ("bad name", BASELINE, "name must be"),
        ):
            with self.subTest(cedar=cedar, name=name), self.assertRaisesRegex(ValueError, problem):
                self.store.create("acme", name, cedar)
        with self.assertRaisesRegex(ValueError, "tenantId"):
            self.store.create("../x", "p", BASELINE)

    def test_seed_loads_each_tenant_once(self):
        self.assertEqual(self.store.seed(SEED), 2)
        names = {p.name: p for p in self.store.list("demo")}
        self.assertEqual(set(names), {"baseline", "internal-context-to-external-tools"})
        rule = names["internal-context-to-external-tools"]
        self.assertEqual((rule.effect, rule.verdict), ("forbid", "deny"))
        self.assertIn("may not post to external services such as GitHub", rule.description)
        self.assertEqual(self.store.seed(SEED), 0)

    def test_examples_are_valid_policies(self):
        for file in sorted((SEED.parent / "examples").glob("*.cedar")):
            with self.subTest(file=file.name):
                self.store.create("examples", file.stem, file.read_text())

    def test_persists_in_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cp.db"
            created = PolicyStore(path).create("acme", "baseline", BASELINE)
            self.assertEqual(PolicyStore(path).get("acme", created.id), created)


class ApiTests(unittest.TestCase):
    TOKEN = "s3cret"

    def setUp(self):
        self.store = PolicyStore()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.store, self.TOKEN))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def api(self, method, path, body=None, token=TOKEN, headers=None):
        request = Request(self.base + path, method=method,
                          data=json.dumps(body).encode() if body is not None else None,
                          headers={"content-type": "application/json", **(headers or {})})
        if token:
            request.add_header("authorization", f"Bearer {token}")
        try:
            with urlopen(request, timeout=5) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else None, dict(response.headers)
        except HTTPError as err:
            with err:
                raw = err.read()
                return err.code, json.loads(raw) if raw else None, dict(err.headers)

    def test_policy_lifecycle(self):
        status, created, headers = self.api("POST", "/v1/tenants/acme/policies",
                                            {"name": "no-internal-to-github", "cedar": SANITIZE,
                                             "description": "internal data stays off public tools"})
        self.assertEqual(status, 201)
        self.assertEqual(headers["location"], f"/v1/tenants/acme/policies/{created['id']}")
        self.assertEqual({k: created[k] for k in ("tenantId", "name", "effect", "verdict", "cedar")},
                         {"tenantId": "acme", "name": "no-internal-to-github", "effect": "forbid",
                          "verdict": "sanitize", "cedar": SANITIZE})

        status, listed, headers = self.api("GET", "/v1/tenants/acme/policies")
        self.assertEqual((status, listed["tenantId"], [p["id"] for p in listed["policies"]]),
                         (200, "acme", [created["id"]]))
        self.assertEqual(self.api("GET", "/v1/tenants/acme/policies", headers={"if-none-match": headers["etag"]})[0],
                         304)

        self.assertEqual(self.api("GET", f"/v1/tenants/acme/policies/{created['id']}")[1], created)
        self.assertEqual(self.api("DELETE", f"/v1/tenants/acme/policies/{created['id']}")[0], 204)
        self.assertEqual(self.api("GET", f"/v1/tenants/acme/policies/{created['id']}")[0], 404)
        self.assertEqual(self.api("DELETE", f"/v1/tenants/acme/policies/{created['id']}")[0], 404)
        status, listed, after = self.api("GET", "/v1/tenants/acme/policies")
        self.assertEqual(listed["policies"], [])
        self.assertNotEqual(after["etag"], headers["etag"])

    def test_errors(self):
        self.api("POST", "/v1/tenants/acme/policies", {"name": "b", "cedar": BASELINE})
        for method, path, body, status, text in (
            ("POST", "/v1/tenants/acme/policies", {"name": "b", "cedar": BASELINE}, 409, "already has"),
            ("POST", "/v1/tenants/acme/policies", {"name": "x", "cedar": "permit ("}, 400, "does not parse"),
            ("POST", "/v1/tenants/acme/policies", {"name": "x", "cedar": BASELINE, "owner": "me"}, 400, "unknown"),
            ("POST", "/v1/tenants/acme/policies", ["x"], 400, "JSON object"),
            ("POST", "/v1/tenants/bad%20id/policies", {"name": "x", "cedar": BASELINE}, 400, "tenantId"),
            ("PUT", "/v1/tenants/acme/policies", {}, 405, "not allowed"),
            ("GET", "/v1/nope", None, 404, "not found"),
        ):
            with self.subTest(method=method, path=path, body=body):
                got, reply, _ = self.api(method, path, body)
                self.assertEqual(got, status)
                self.assertIn(text, reply["error"])

    def test_requires_the_token_when_configured(self):
        for token in (None, "wrong"):
            with self.subTest(token=token):
                status, reply, _ = self.api("GET", "/v1/tenants/acme/policies", token=token)
                self.assertEqual(status, 401)
        self.assertEqual(self.api("GET", "/healthz", token=None)[0], 200)

    def test_logs_every_api_call(self):
        with self.assertLogs("controlplane", "INFO") as logs:
            self.api("POST", "/v1/tenants/acme/policies", {"name": "b", "cedar": BASELINE})
            self.api("GET", "/v1/tenants/acme/policies")
            self.api("GET", "/v1/tenants/acme/policies", token=None)
            self.api("GET", "/v1/nope")
            self.api("GET", "/healthz", token=None)
        calls = [line.split(" -> ")[0].rsplit(":", 1)[1] + " -> " + line.split(" -> ")[1].split()[0]
                 for line in logs.output if " -> " in line]
        self.assertEqual(calls, ["POST /v1/tenants/acme/policies -> 201",
                                 "GET /v1/tenants/acme/policies -> 200",
                                 "GET /v1/tenants/acme/policies -> 401",
                                 "GET /v1/nope -> 404"])


if __name__ == "__main__":
    unittest.main()
