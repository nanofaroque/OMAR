"""The Cedar model the gateway evaluates, and validation of authored policies.

Every request through the gateway is one Cedar authorization request:

* principal: ``Chat::"<chatId>"``, with the tags the gateway holds for it;
* action: ``call_tool`` (MCP tools/call), ``discover`` (any other MCP
  message: server/discover, tools/list, ...) or ``invoke`` (a non-MCP
  request, e.g. an LLM call);
* resource: ``Target::"<service>/<tool>"``, with the target service (from the
  ``Host`` header) and the MCP tool name (empty unless ``call_tool``).

Cedar only answers permit or deny; the gateway has four verdicts, so each
policy says which one it means in a ``@verdict`` annotation:

* ``permit`` policies: ``allow`` (default) or ``transform`` (forward with PII
  redacted). If any matching permit says ``transform``, the request is
  transformed.
* ``forbid`` policies: ``deny`` (default) or ``sanitize`` (block, but let the
  caller retry once, redacted). If several match, ``deny`` wins.

Cedar denies by default, so a tenant needs at least one permit policy (e.g.
``permit (principal, action, resource);``) for anything to pass.
"""

from __future__ import annotations

import json

import cedarpy

SCHEMA = """
entity Chat {
  tags: Set<String>,
};

entity Target {
  service: String,
  tool: String,
};

action call_tool, discover, invoke appliesTo {
  principal: [Chat],
  resource: [Target],
};
"""

VERDICTS = {"permit": ("allow", "transform"), "forbid": ("deny", "sanitize")}


def parse(cedar: str) -> dict:
    """Validate one authored policy; return its JSON (EST) form.

    Raises ``ValueError`` with a message fit for an API caller.
    """
    if not isinstance(cedar, str) or not cedar.strip():
        raise ValueError("cedar must be a non-empty string")
    try:
        policies = json.loads(cedarpy.policies_to_json_str(cedar))
    except ValueError as exc:
        raise ValueError(f"cedar does not parse: {exc}") from exc
    static = policies.get("staticPolicies", {})
    if policies.get("templates") or len(static) != 1:
        raise ValueError("cedar must contain exactly one static policy (no templates)")
    est = next(iter(static.values()))

    allowed = VERDICTS[est["effect"]]
    verdict = est.get("annotations", {}).get("verdict", allowed[0])
    if verdict not in allowed:
        raise ValueError(f"@verdict on a {est['effect']} policy must be one of {list(allowed)}, not {verdict!r}")

    result = cedarpy.validate_policies(cedar, SCHEMA)
    if not result.validation_passed:
        problems = "; ".join(str(e) for e in result.errors)
        raise ValueError(f"cedar does not match the gateway schema: {problems}")
    return est


def verdict_of(est: dict) -> str:
    return est.get("annotations", {}).get("verdict", VERDICTS[est["effect"]][0])
