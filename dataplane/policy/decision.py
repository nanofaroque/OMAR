"""Cedar decisions from (tenant, target service, MCP tool, chat tags).

Each tenant's policies are Cedar, authored in the control plane
(``../controlplane``) and fetched from it by ``PolicyStore``. Every request is
one Cedar authorization request:

* principal ``Chat`` with ``tags`` (the chat's accumulated tags);
* action ``call_tool`` (MCP tools/call), ``discover`` (other MCP messages) or
  ``invoke`` (non-MCP requests, e.g. LLM calls);
* resource ``Target`` with ``service`` (from ``Host``) and ``tool``.

Cedar says permit or deny; each policy's ``@verdict`` annotation says which
gateway verdict it means. A permit is ``allow`` unless a matching permit says
``transform``. A deny is the verdict of the matching forbid policies, ``deny``
beating ``sanitize``; with no forbid involved (no permit matched) it is
``deny``. The decision names the first such policy by name and reports the
chat tags any of them mention.

Requests to the gateway's own hosts are denied before any tenant policy is
consulted, so no tenant can point the forward proxy at the gateway, the policy
server or the control plane.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from fnmatch import fnmatchcase
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

import cedarpy

LOG = logging.getLogger("policy.rules")

# A request with no tenant may only discover (server/discover, tools/list):
# that carries no chat data, and MCP clients probe servers before any call.
NO_TENANT_DISCOVERY = 'permit (principal, action == Action::"discover", resource);'

# Not tenant-configurable: the gateway's own hosts.
GUARDED_SERVICES = ("localhost", "127.*", "0.0.0.0", "::1", "envoy", "policy", "controlplane", "")
TENANT_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class Verdict(str, Enum):
    ALLOW = "allow"          # forward unchanged
    TRANSFORM = "transform"  # gateway redacts, then forwards
    SANITIZE = "sanitize"    # reject; caller must sanitize and retry
    DENY = "deny"            # reject outright

    @property
    def forwards(self) -> bool:
        return self in (Verdict.ALLOW, Verdict.TRANSFORM)


def parse_tags(tags_header: str) -> frozenset[str]:
    """Comma-separated, trimmed, case-insensitive tokens."""
    return frozenset(t for t in (tag.strip().lower() for tag in tags_header.split(",")) if t)


def service_from_authority(authority: str) -> str:
    """``github:8084`` -> ``github``. Handles bracketed IPv6 literals."""
    authority = authority.strip().lower()
    if authority.startswith("["):
        return authority[1:].split("]", 1)[0]
    return authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    service: str
    tool: str | None = None
    rule: str | None = None
    matched_tags: tuple[str, ...] = ()
    # The Cedar request that was evaluated and what Cedar answered, for logs.
    cedar: str | None = None


@dataclass(frozen=True)
class _Compiled:
    name: str
    effect: str
    verdict: Verdict
    literals: frozenset[str]  # string literals in the conditions, to report matched tags


def _literals(node) -> set[str]:
    if isinstance(node, dict):
        found = {node["Value"]} if isinstance(node.get("Value"), str) else set()
        for value in node.values():
            found |= _literals(value)
        return found
    if isinstance(node, list):
        return set().union(*(_literals(n) for n in node)) if node else set()
    return set()


class Policy:
    """One tenant's Cedar policy set, ready to evaluate."""

    def __init__(self, records: Iterable[dict], fallback_rule: str = "no-permit"):
        """``records`` are control-plane policies: ``id``, ``name``, ``cedar``.
        Raises ``ValueError`` if any of them is not exactly one static policy."""
        self._compiled: dict[str, _Compiled] = {}
        static: dict[str, dict] = {}
        for record in records:
            parsed = json.loads(cedarpy.policies_to_json_str(record["cedar"]))
            policies = parsed.get("staticPolicies", {})
            if parsed.get("templates") or len(policies) != 1:
                raise ValueError(f"policy {record.get('id')!r} must be exactly one static policy")
            est = next(iter(policies.values()))
            default = Verdict.ALLOW if est["effect"] == "permit" else Verdict.DENY
            verdict = Verdict(est.get("annotations", {}).get("verdict", default.value))
            # Keyed by the control-plane id, so Cedar's reasons name our policies.
            static[record["id"]] = est
            self._compiled[record["id"]] = _Compiled(
                record.get("name") or record["id"], est["effect"], verdict, frozenset(_literals(est["conditions"]))
            )
        self._set = cedarpy.PolicySet.from_json_str(
            json.dumps({"templates": {}, "staticPolicies": static, "templateLinks": []})
        )
        self.fallback_rule = fallback_rule

    def __len__(self) -> int:
        return len(self._compiled)

    def evaluate(self, service: str, tags: str | Iterable[str], tool: str | None = "") -> Decision:
        """``tags`` is the chat's tag set (or a comma-separated string).
        ``tool`` is the MCP tool name, ``None`` for a non-invocation MCP
        message, or ``""`` for a non-MCP request."""
        tags = parse_tags(tags if isinstance(tags, str) else ",".join(tags))
        if any(fnmatchcase(service, pattern) for pattern in GUARDED_SERVICES):
            return Decision(Verdict.DENY, service, tool, "gateway-internal-hosts")

        action = "discover" if tool is None else ("invoke" if tool == "" else "call_tool")
        request = {
            "principal": 'Chat::"chat"',
            "action": f'Action::"{action}"',
            "resource": 'Target::"target"',
            "context": {},
        }
        entities = [
            {"uid": {"type": "Chat", "id": "chat"}, "attrs": {"tags": sorted(tags)}, "parents": []},
            {"uid": {"type": "Target", "id": "target"},
             "attrs": {"service": service, "tool": tool or ""}, "parents": []},
        ]
        result = cedarpy.is_authorized(request, self._set, entities)
        if result.diagnostics.errors:
            # Cedar skips a policy whose evaluation errors; say so.
            LOG.warning("cedar evaluation errors: %s", result.diagnostics.errors)
        # Cedar reports reasons in no particular order.
        reasons = sorted((self._compiled[r] for r in result.diagnostics.reasons if r in self._compiled),
                         key=lambda p: p.name)
        trace = (
            f'principal=Chat{{tags: {json.dumps(sorted(tags))}}} action=Action::"{action}" '
            f'resource=Target{{service: "{service}", tool: "{tool or ""}"}} '
            f'-> {"Allow" if result.allowed else "Deny"} by {[p.name for p in reasons] or "no policy"}'
        )

        if result.allowed:
            verdict = Verdict.TRANSFORM if any(p.verdict is Verdict.TRANSFORM for p in reasons) else Verdict.ALLOW
        elif any(p.effect == "forbid" for p in reasons):
            verdict = Verdict.DENY if any(p.verdict is Verdict.DENY for p in reasons) else Verdict.SANITIZE
        else:
            return Decision(Verdict.DENY, service, tool, self.fallback_rule, cedar=trace)
        if verdict is Verdict.ALLOW:
            return Decision(Verdict.ALLOW, service, tool, cedar=trace)
        deciding = [p for p in reasons if p.verdict is verdict]
        matched = tags & frozenset().union(*(p.literals for p in deciding))
        return Decision(verdict, service, tool, deciding[0].name, tuple(sorted(matched)), trace)


@dataclass
class _Cached:
    policy: Policy
    etag: str | None
    checked: float


class PolicyStore:
    """Each tenant's policy, fetched from the control plane and cached.

    A tenant's policies are fetched on first use and re-checked (with
    ``If-None-Match``) at most every ``refresh`` seconds. If the control plane
    is unreachable or returns something unusable, the last good policy stays
    in force; a tenant that has never loaded is denied (fail closed). A
    request with no tenant may only discover.
    """

    def __init__(self, url: str | None = None, token: str | None = None, refresh: float | None = None,
                 timeout: float = 1.0, max_tenants: int = 1000, clock=time.monotonic, opener=urlopen):
        self.url = (url or os.environ.get("CONTROLPLANE_URL", "http://controlplane:8090")).rstrip("/")
        self.token = token if token is not None else os.environ.get("CONTROLPLANE_TOKEN")
        self.refresh = refresh if refresh is not None else float(os.environ.get("POLICY_REFRESH_SECONDS", "5"))
        self.timeout = timeout
        self.max_tenants = max_tenants
        self._clock = clock
        self._open = opener
        self._cache: OrderedDict[str, _Cached] = OrderedDict()
        self._lock = threading.Lock()
        self._tenant_locks: dict[str, threading.Lock] = {}
        self._no_tenant = Policy([{"id": "no-tenant", "name": "no-tenant-discovery",
                                    "cedar": NO_TENANT_DISCOVERY}], "no-tenant")
        self._invalid_tenant = Policy([], "invalid-tenant")

    def current(self, tenant: str | None) -> Policy:
        if not tenant:
            return self._no_tenant
        if not TENANT_PATTERN.match(tenant):
            return self._invalid_tenant
        with self._lock:
            cached = self._cache.get(tenant)
            if cached is not None:
                self._cache.move_to_end(tenant)
                if self._clock() - cached.checked < self.refresh:
                    return cached.policy
            lock = self._tenant_locks.setdefault(tenant, threading.Lock())
        with lock:  # one fetch per tenant at a time
            with self._lock:
                cached = self._cache.get(tenant)
            if cached is not None and self._clock() - cached.checked < self.refresh:
                return cached.policy
            fresh = self._fetch(tenant, cached)
            with self._lock:
                self._cache[tenant] = fresh
                self._cache.move_to_end(tenant)
                while len(self._cache) > self.max_tenants:
                    evicted, _ = self._cache.popitem(last=False)
                    self._tenant_locks.pop(evicted, None)
            return fresh.policy

    def _fetch(self, tenant: str, cached: _Cached | None) -> _Cached:
        now = self._clock()
        headers = {"accept": "application/json"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        if cached and cached.etag:
            headers["if-none-match"] = cached.etag
        request = Request(f"{self.url}/v1/tenants/{quote(tenant, safe='')}/policies", headers=headers)
        try:
            with self._open(request, timeout=self.timeout) as response:
                body = json.load(response)
                etag = response.headers.get("etag")
            policy = Policy(body["policies"])
            LOG.info("loaded %d policy(ies) for tenant %s", len(policy), tenant)
            return _Cached(policy, etag, now)
        except HTTPError as exc:
            exc.close()
            if exc.code == 304 and cached:
                return _Cached(cached.policy, cached.etag, now)
            problem = f"HTTP {exc.code}"
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problem = str(exc) or type(exc).__name__
        if cached:
            LOG.error("policies for tenant %s unavailable (%s); keeping current policy", tenant, problem)
            return _Cached(cached.policy, cached.etag, now)
        LOG.error("policies for tenant %s unavailable (%s); denying", tenant, problem)
        return _Cached(Policy([], "policy-unavailable"), None, now)
