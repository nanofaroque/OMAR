"""GitHub MCP server (mock): python -m tools.github  (tools: post_issue_comment, create_issue)

An external destination: whatever is posted becomes visible outside the
company. Nothing is sent to GitHub. What the server receives is kept in
memory and shown on a read-only page (``VIEW_PORT``, default 8080), so a demo
can show exactly what would have been made public. Restart the server to
clear it.
"""

from __future__ import annotations

import hashlib
import html
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import protocol as w

from .base import CallContext, McpServer, Tool, ToolResult

# Everything the mock has "published", oldest first.
_POSTED: list[dict] = []
_POSTED_LOCK = threading.Lock()


def _record(kind: str, repo: str, number: int | None, title: str, body: str) -> int:
    """Keep a posted item; a new issue (``number=None``) gets the next number from 101."""
    with _POSTED_LOCK:
        if number is None:
            number = 101 + sum(1 for p in _POSTED if p["kind"] == "issue" and p["repo"] == repo)
        _POSTED.append({
            "kind": kind, "repo": repo, "number": number, "title": title, "body": body,
            "at": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        })
    return number


def post_issue_comment(args: dict, ctx: CallContext) -> ToolResult:
    # Mock: nothing is actually posted. The id is derived from the arguments.
    repo, issue = args["repo"], args["issue_number"]
    digest = hashlib.sha256(f"{repo}#{issue}:{args['body']}".encode()).digest()
    comment_id = int.from_bytes(digest[:4], "big")
    _record("comment", repo, issue, f"Comment on #{issue}", args["body"])
    structured = {
        "status": "posted",
        "comment_id": comment_id,
        "url": f"https://github.com/{repo}/issues/{issue}#issuecomment-{comment_id}",
        "repo": repo,
        "issue_number": issue,
    }
    provenance = ctx.provenance(
        structured,
        origin=f"urn:demo:github:{repo}",
        # The comment is on a public issue tracker.
        classification="public",
        details={
            "repo": repo,
            "issueNumber": issue,
            "bodyLength": len(args["body"]),
            "delivery": "mock: never posted",
        },
    )
    return ToolResult(structured, meta={w.META_PROVENANCE: provenance})


def create_issue(args: dict, ctx: CallContext) -> ToolResult:
    # Mock: nothing is actually created. Issue numbers count up from 101.
    repo, title, body = args["repo"], args["title"], args.get("body", "")
    number = _record("issue", repo, None, title, body)
    structured = {
        "status": "created",
        "issue_number": number,
        "url": f"https://github.com/{repo}/issues/{number}",
        "repo": repo,
    }
    provenance = ctx.provenance(
        structured,
        origin=f"urn:demo:github:{repo}",
        # The issue is on a public issue tracker.
        classification="public",
        details={
            "repo": repo,
            "issueNumber": number,
            "bodyLength": len(body),
            "delivery": "mock: never created",
        },
    )
    return ToolResult(structured, meta={w.META_PROVENANCE: provenance})


SERVER = McpServer(
    name="github",
    title="GitHub",
    version="1.0.0",
    tools=[
        Tool(
            name="post_issue_comment",
            title="Post issue comment",
            description="Post a comment on a GitHub issue.",
            input_schema={
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "owner/name, e.g. octo-org/roadmap"},
                    "issue_number": {"type": "integer", "minimum": 1},
                    "body": {"type": "string", "description": "Comment text (Markdown)"},
                },
                "required": ["repo", "issue_number", "body"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["posted"]},
                    "comment_id": {"type": "integer"},
                    "url": {"type": "string"},
                    "repo": {"type": "string"},
                    "issue_number": {"type": "integer"},
                },
                "required": ["status", "comment_id", "url", "repo", "issue_number"],
                "additionalProperties": False,
            },
            annotations={
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": True,
            },
            handler=post_issue_comment,
        ),
        Tool(
            name="create_issue",
            title="Create issue",
            description="Open a new issue in a GitHub repository.",
            input_schema={
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "owner/name, e.g. octo-org/export-service"},
                    "title": {"type": "string"},
                    "body": {"type": "string", "description": "Issue text (Markdown)"},
                },
                "required": ["repo", "title"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["created"]},
                    "issue_number": {"type": "integer"},
                    "url": {"type": "string"},
                    "repo": {"type": "string"},
                },
                "required": ["status", "issue_number", "url", "repo"],
                "additionalProperties": False,
            },
            annotations={
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": True,
            },
            handler=create_issue,
        ),
    ],
)


_PAGE = """<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="2">
<title>Public issue tracker (mock)</title>
<style>
body {{ font: 15px/1.5 -apple-system, system-ui, sans-serif; max-width: 860px; margin: 2em auto; color: #1f2328; }}
h1 {{ font-size: 1.3em; }} .note {{ color: #59636e; }}
.item {{ border: 1px solid #d1d9e0; border-radius: 6px; margin: 1em 0; }}
.head {{ background: #f6f8fa; padding: .5em 1em; border-bottom: 1px solid #d1d9e0; }}
.badge {{ background: #1f883d; color: #fff; border-radius: 1em; padding: 0 .6em; font-size: .8em; }}
pre {{ white-space: pre-wrap; margin: 0; padding: 1em; font: 13px/1.5 ui-monospace, monospace; }}
</style>
<h1>Public issue tracker <span class="note">(mock: what anyone on the internet would see)</span></h1>
{items}
"""


def render() -> str:
    with _POSTED_LOCK:
        posted = list(reversed(_POSTED))  # newest first
    if not posted:
        items = '<p class="note">Nothing has been posted.</p>'
    else:
        items = "".join(
            f'<div class="item"><div class="head"><span class="badge">public</span> '
            f'<b>{html.escape(p["repo"])}</b> &middot; '
            f'{"Issue #" + str(p["number"]) + ": " if p["kind"] == "issue" else ""}'
            f'{html.escape(p["title"])} <span class="note">&middot; {p["at"]}</span></div>'
            f'<pre>{html.escape(p["body"])}</pre></div>'
            for p in posted
        )
    return _PAGE.format(items=items)


class _View(BaseHTTPRequestHandler):
    """Read-only page of everything posted. It is not MCP and accepts no input."""

    def do_GET(self) -> None:
        page = render().encode()
        self.send_response(200)
        self.send_header("content-type", "text/html; charset=utf-8")
        self.send_header("content-length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, fmt: str, *args) -> None:
        pass


def serve_view(port: int) -> None:
    server = ThreadingHTTPServer(("0.0.0.0", port), _View)
    threading.Thread(target=server.serve_forever, daemon=True).start()


if __name__ == "__main__":
    serve_view(int(os.environ.get("VIEW_PORT", "8080")))
    SERVER.serve(8084)
