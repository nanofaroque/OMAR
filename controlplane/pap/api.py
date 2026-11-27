"""The PAP's HTTP routes: create, list, get and delete a tenant's policies.

    POST   /v1/tenants/{tenantId}/policies              create  {"name", "cedar", "description"?}
    GET    /v1/tenants/{tenantId}/policies              list    (ETag; If-None-Match -> 304)
    GET    /v1/tenants/{tenantId}/policies/{policyId}   details
    DELETE /v1/tenants/{tenantId}/policies/{policyId}   delete

The gateway's policy server reads the list endpoint.
"""

from __future__ import annotations

import logging
import re

from ..web import ApiError, Reply, Request, Route
from .store import Conflict, NotFound, PolicyStore, etag

LOG = logging.getLogger("controlplane.pap")

ROUTE = re.compile(r"^/v1/tenants/(?P<tenant>[^/]+)/policies(?:/(?P<policy>[^/]+))?/?$")


def routes(store: PolicyStore) -> list[Route]:
    def policies(request: Request, tenant: str, policy: str | None) -> Reply:
        try:
            if policy is None and request.method == "GET":
                policies = store.list(tenant)
                tag = etag(policies)
                if request.headers.get("if-none-match") == tag:
                    return 304, None, {"etag": tag}
                return 200, {"tenantId": tenant, "policies": [p.to_dict() for p in policies]}, {"etag": tag}
            if policy is None and request.method == "POST":
                body = request.json_object({"name", "cedar", "description"})
                created = store.create(tenant, body.get("name"), body.get("cedar"), body.get("description", ""))
                LOG.info("created tenant=%s policy=%s name=%s verdict=%s",
                         tenant, created.id, created.name, created.verdict)
                return 201, created.to_dict(), {"location": f"/v1/tenants/{tenant}/policies/{created.id}"}
            if policy is not None and request.method == "GET":
                return 200, store.get(tenant, policy).to_dict(), {}
            if policy is not None and request.method == "DELETE":
                store.delete(tenant, policy)
                LOG.info("deleted tenant=%s policy=%s", tenant, policy)
                return 204, None, {}
        except NotFound as exc:
            raise ApiError(404, str(exc))
        except Conflict as exc:
            raise ApiError(409, str(exc))
        except ValueError as exc:
            raise ApiError(400, str(exc))
        raise ApiError(405, f"{request.method} not allowed here")

    return [(ROUTE, policies)]
