"""What the control plane's HTTP server and its modules' routes share."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

MAX_BODY = 64 * 1024

# (status, JSON payload or None, extra headers)
Reply = tuple[int, "dict | None", dict]


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass
class Request:
    method: str
    headers: Mapping[str, str]
    body: bytes

    def json_object(self, allowed: set[str]) -> dict:
        try:
            value = json.loads(self.body or b"null")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ApiError(400, "body must be JSON")
        if not isinstance(value, dict):
            raise ApiError(400, "body must be a JSON object")
        unknown = set(value) - allowed
        if unknown:
            raise ApiError(400, f"unknown field(s): {', '.join(sorted(unknown))}")
        return value


# A route: path pattern, and a handler taking the request and the pattern's named groups.
Route = tuple[re.Pattern, Callable[..., Reply]]
