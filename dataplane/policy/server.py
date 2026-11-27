"""Envoy sidecar policy service.

Hosts two gRPC services on a single port:

* ``envoy.service.auth.v3.Authorization`` (ext_authz) - evaluates the
  tenant's Cedar policies (fetched from the control plane) against (target
  service, MCP tool, the chat's tags). ALLOW / TRANSFORM
  forward the request. SANITIZE / DENY answer the caller directly: for an MCP
  tools/call that is a tool result with ``isError: true``; for other MCP
  messages a JSON-RPC error; for non-MCP requests a 403 with a JSON
  explanation.
* ``envoy.service.ext_proc.v3.ExternalProcessor`` (ext_proc) - strips the
  gateway's ``_meta`` keys from MCP requests, rewrites the request body when
  the verdict was TRANSFORM (ext_authz is not allowed to mutate payloads), and
  adds the classification of each tool result to the chat's tags.

Both share one ``ChatStore``: (tenant, chat id) -> tags. See ``policy.state``.

    pip install -r requirements.txt
    python -m policy.server
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
from concurrent import futures
from dataclasses import replace

import grpc
from envoy.config.core.v3 import base_pb2
from envoy.service.auth.v3 import external_auth_pb2 as auth
from envoy.service.auth.v3 import external_auth_pb2_grpc as auth_grpc
from envoy.service.ext_proc.v3 import external_processor_pb2 as ext_proc
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as ext_proc_grpc
from envoy.type.v3 import http_status_pb2
from google.rpc import code_pb2, status_pb2

import mcpwire as w

from . import mcp
from .decision import Decision, PolicyStore, Verdict, service_from_authority
from .detectors import redact_path, scan
from .state import ChatStore

LOG = logging.getLogger("policy")

DECISION_HEADER = "x-sensitivity-decision"
REDACTIONS_HEADER = "x-sensitivity-redactions"


def chat_key(tenant_id: str | None, chat_id: str | None) -> str | None:
    """Chats are scoped to their tenant: equal chat ids in two tenants never share tags."""
    return f"{tenant_id}/{chat_id}" if tenant_id and chat_id else None


def _header(key: str, value: str) -> base_pb2.HeaderValueOption:
    """Header option for ext_authz, which reads HeaderValue.value."""
    return base_pb2.HeaderValueOption(
        header=base_pb2.HeaderValue(key=key, value=value),
        append_action=base_pb2.HeaderValueOption.OVERWRITE_IF_EXISTS_OR_ADD,
    )


def _proc_header(key: str, value: str) -> base_pb2.HeaderValueOption:
    """Header option for ext_proc, which reads HeaderValue.raw_value instead.

    Using `value` here silently produces empty headers upstream.
    """
    return base_pb2.HeaderValueOption(
        header=base_pb2.HeaderValue(key=key, raw_value=value.encode("utf-8")),
        append_action=base_pb2.HeaderValueOption.OVERWRITE_IF_EXISTS_OR_ADD,
    )


class PolicyService(auth_grpc.AuthorizationServicer):
    """ext_authz: decide from (target service, MCP tool, the chat's tags).

    The body is read only to identify the MCP method, tool name, request id,
    chat id and added tags; content scanning happens in ext_proc, and only for
    TRANSFORM.
    """

    def __init__(self, store: PolicyStore | None = None, chats: ChatStore | None = None):
        self.store = store or PolicyStore()
        self.chats = chats or ChatStore()

    def Check(self, request, context):
        http = request.attributes.request.http
        msg = mcp.parse(http.raw_body or http.body.encode())

        if isinstance(msg, mcp.Batch):
            return _rpc_reply(400, w.error(None, w.INVALID_REQUEST, "JSON-RPC batches are not supported"))
        if msg is not None and (problem := msg.header_mismatch(http.headers)):
            return _rpc_reply(400, w.error(msg.rpc_id, w.HEADER_MISMATCH, problem))

        if msg is None:
            tool = ""  # not MCP: the whole request is the invocation
            tenant_id = http.headers.get(w.H_TENANT_ID) or None
            chat_id = chat_key(tenant_id, http.headers.get(w.H_CHAT_ID))
        else:
            # discovery/notifications carry no tool arguments
            tool = msg.tool if msg.method == "tools/call" else None
            tenant_id = msg.tenant_id
            chat_id = chat_key(tenant_id, msg.chat_id)
            self.chats.add_tags(chat_id, msg.tags)
        is_call = msg is not None and msg.method == "tools/call" and msg.is_request

        service = service_from_authority(http.host)
        decision = self.store.current(tenant_id).evaluate(service, self.chats.tags(chat_id), tool)
        retried = (
            decision.verdict is Verdict.SANITIZE
            and is_call
            and self.chats.take_retry(chat_id, service, tool)
        )
        if retried:
            # The one retry a sanitize block allows: forward it, redacted.
            decision = replace(decision, verdict=Verdict.TRANSFORM)
        if decision.cedar:
            LOG.info("cedar tenant=%s %s", tenant_id or "-", decision.cedar)
        LOG.info(
            "ext_authz chat=%s service=%s method=%s tool=%s verdict=%s%s rule=%s tags=%s",
            chat_id or tenant_id or "-",
            decision.service,
            msg.method if msg else "-",
            decision.tool or "-",
            decision.verdict.value,
            " (sanitized retry)" if retried else "",
            decision.rule,
            ",".join(decision.matched_tags) or "-",
        )
        if not decision.verdict.forwards:
            if msg is None:
                return _denied(decision)
            if is_call:
                retry = decision.verdict is Verdict.SANITIZE and chat_id is not None
                if retry:
                    self.chats.grant_retry(chat_id, service, tool)
                # HTTP 200: a well-formed tool result the model can act on.
                return _rpc_reply(200, mcp.blocked_tool_result(msg.rpc_id, decision, retry), decision)
            return _rpc_reply(403, mcp.blocked_error(msg.rpc_id, decision), decision)

        return auth.CheckResponse(
            status=status_pb2.Status(code=code_pb2.OK),
            ok_response=auth.OkHttpResponse(
                headers=[
                    _header(DECISION_HEADER, decision.verdict.value),
                    _header(REDACTIONS_HEADER, "0"),
                ]
            ),
        )


def _denied(decision: Decision) -> auth.CheckResponse:
    """403 back to the caller; SANITIZE tells it how to make the call acceptable."""
    tags = list(decision.matched_tags)
    if decision.verdict is Verdict.SANITIZE:
        message = f"This conversation is tagged {tags}, which may not be sent to '{decision.service}'."
    else:
        message = f"Calls to '{decision.service}' are blocked by policy."
    body = {
        "decision": decision.verdict.value,
        "service": decision.service,
        "rule": decision.rule,
        "matched_tags": tags,
        "message": message,
    }
    return auth.CheckResponse(
        status=status_pb2.Status(code=code_pb2.PERMISSION_DENIED),
        denied_response=auth.DeniedHttpResponse(
            status=http_status_pb2.HttpStatus(code=http_status_pb2.Forbidden),
            headers=[
                _header("content-type", "application/json"),
                _header(DECISION_HEADER, decision.verdict.value),
            ],
            body=json.dumps(body),
        ),
    )


def _rpc_reply(status: int, message: dict, decision: Decision | None = None) -> auth.CheckResponse:
    """Answer an MCP request from the gateway without reaching the server."""
    headers = [_header("content-type", "application/json")]
    if decision is not None:
        headers.append(_header(DECISION_HEADER, decision.verdict.value))
    return auth.CheckResponse(
        status=status_pb2.Status(code=code_pb2.PERMISSION_DENIED),
        denied_response=auth.DeniedHttpResponse(
            status=http_status_pb2.HttpStatus(code=status),
            headers=headers,
            body=json.dumps(message),
        ),
    )


def _headers_to_dict(header_map) -> dict[str, str]:
    out: dict[str, str] = {}
    for header in header_map.headers:
        value = header.value or header.raw_value.decode("utf-8", "replace")
        out[header.key.lower()] = value
    return out


class ExternalProcessor(ext_proc_grpc.ExternalProcessorServicer):
    """ext_proc: strip the gateway's _meta, apply the redaction the TRANSFORM
    verdict called for, and tag the chat with each tool result's classification.

    One stream is one HTTP exchange, so what the request said (chat id, method)
    is still known when the response passes back.
    """

    def __init__(self, chats: ChatStore | None = None):
        self.chats = chats or ChatStore()

    def Process(self, request_iterator, context):
        transform = False
        path_redactions = 0
        chat_id = None
        is_call = False

        for request in request_iterator:
            phase = request.WhichOneof("request")

            if phase == "request_headers":
                headers = _headers_to_dict(request.request_headers.headers)
                transform = headers.get(DECISION_HEADER) == Verdict.TRANSFORM.value
                common = ext_proc.CommonResponse()
                if transform:
                    # Sensitive values in the URL cannot be fixed by a body
                    # mutation, so rewrite the request target here.
                    new_path, path_redactions = redact_path(headers.get(":path", ""))
                    if path_redactions:
                        common.header_mutation.set_headers.append(_proc_header(":path", new_path))
                        common.header_mutation.set_headers.append(
                            _proc_header(REDACTIONS_HEADER, str(path_redactions))
                        )
                        common.clear_route_cache = True
                        LOG.info(
                            "ext_proc redacted %d query value(s)",
                            path_redactions,
                        )
                yield ext_proc.ProcessingResponse(
                    request_headers=ext_proc.HeadersResponse(response=common)
                )

            elif phase == "request_body":
                body = original = request.request_body.body
                common = ext_proc.CommonResponse()
                msg = mcp.parse(body)
                if isinstance(msg, mcp.McpMessage):
                    chat_id, is_call = chat_key(msg.tenant_id, msg.chat_id), msg.method == "tools/call"
                    body = mcp.strip_chat_meta(body) or body
                if transform and body:
                    result = scan(body.decode("utf-8", "replace"))
                    body = result.redacted.encode("utf-8")
                    common.header_mutation.set_headers.append(
                        _proc_header(
                            REDACTIONS_HEADER, str(result.redaction_count + path_redactions)
                        )
                    )
                    LOG.info("ext_proc redacted %d span(s)", result.redaction_count)
                if body != original:
                    common.body_mutation.body = body
                    # The length changed, so keep framing consistent for the
                    # upstream rather than falling back to chunked.
                    common.header_mutation.set_headers.append(
                        _proc_header("content-length", str(len(body)))
                    )
                yield ext_proc.ProcessingResponse(
                    request_body=ext_proc.BodyResponse(response=common)
                )

            elif phase == "request_trailers":
                yield ext_proc.ProcessingResponse(request_trailers=ext_proc.TrailersResponse())
            elif phase == "response_headers":
                yield ext_proc.ProcessingResponse(
                    response_headers=ext_proc.HeadersResponse(response=ext_proc.CommonResponse())
                )
            elif phase == "response_body":
                label = mcp.result_classification(request.response_body.body) if chat_id and is_call else None
                if label:
                    self.chats.add_tags(chat_id, [label])
                    LOG.info("ext_proc chat=%s tagged %s; tags=%s", chat_id, label,
                             ",".join(sorted(self.chats.tags(chat_id))))
                yield ext_proc.ProcessingResponse(
                    response_body=ext_proc.BodyResponse(response=ext_proc.CommonResponse())
                )
            elif phase == "response_trailers":
                yield ext_proc.ProcessingResponse(response_trailers=ext_proc.TrailersResponse())


def serve(host: str = "0.0.0.0", port: int = 50051) -> grpc.Server:
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=16))
    chats = ChatStore()
    auth_grpc.add_AuthorizationServicer_to_server(PolicyService(chats=chats), server)
    ext_proc_grpc.add_ExternalProcessorServicer_to_server(ExternalProcessor(chats), server)
    server.add_insecure_port(f"{host}:{port}")
    server.start()
    LOG.info("policy service listening on %s:%d", host, port)
    return server


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    server = serve(
        host=os.environ.get("POLICY_HOST", "0.0.0.0"),
        port=int(os.environ.get("POLICY_PORT", "50051")),
    )
    signal.signal(signal.SIGTERM, lambda *_: server.stop(3))
    server.wait_for_termination()


if __name__ == "__main__":
    main()
