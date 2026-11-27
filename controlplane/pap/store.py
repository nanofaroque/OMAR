"""SQLite storage for tenants' policies."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import cedar

ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class NotFound(Exception):
    pass


class Conflict(Exception):
    pass


@dataclass(frozen=True)
class Policy:
    id: str
    tenantId: str
    name: str
    description: str
    effect: str   # "permit" | "forbid", from the Cedar text
    verdict: str  # gateway verdict, from @verdict or the effect's default
    cedar: str
    createdAt: str

    def to_dict(self) -> dict:
        return asdict(self)


def check_tenant(tenant_id: str) -> None:
    if not ID_PATTERN.match(tenant_id or ""):
        raise ValueError("tenantId must be 1-64 characters of letters, digits, '.', '_' or '-'")


class PolicyStore:
    def __init__(self, path: str | Path = ":memory:"):
        # One connection shared across request threads, serialised by a lock.
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock, self._db:
            self._db.execute(
                """CREATE TABLE IF NOT EXISTS policies (
                       id TEXT PRIMARY KEY,
                       tenant_id TEXT NOT NULL,
                       name TEXT NOT NULL,
                       description TEXT NOT NULL,
                       effect TEXT NOT NULL,
                       verdict TEXT NOT NULL,
                       cedar TEXT NOT NULL,
                       created_at TEXT NOT NULL,
                       UNIQUE (tenant_id, name))"""
            )

    def create(self, tenant_id: str, name: str, cedar_text: str, description: str = "") -> Policy:
        check_tenant(tenant_id)
        if not isinstance(name, str) or not NAME_PATTERN.match(name):
            raise ValueError("name must be 1-128 characters of letters, digits, '.', '_' or '-'")
        if not isinstance(description, str):
            raise ValueError("description must be a string")
        est = cedar.parse(cedar_text)
        policy = Policy(
            id="pol-" + uuid.uuid4().hex[:12],
            tenantId=tenant_id,
            name=name,
            description=description,
            effect=est["effect"],
            verdict=cedar.verdict_of(est),
            cedar=cedar_text,
            createdAt=datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        )
        try:
            with self._lock, self._db:
                self._db.execute(
                    "INSERT INTO policies VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (policy.id, tenant_id, name, description, policy.effect, policy.verdict,
                     cedar_text, policy.createdAt),
                )
        except sqlite3.IntegrityError as exc:
            raise Conflict(f"tenant {tenant_id!r} already has a policy named {name!r}") from exc
        return policy

    def list(self, tenant_id: str) -> list[Policy]:
        check_tenant(tenant_id)
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM policies WHERE tenant_id = ? ORDER BY created_at, name", (tenant_id,)
            ).fetchall()
        return [_policy(row) for row in rows]

    def get(self, tenant_id: str, policy_id: str) -> Policy:
        check_tenant(tenant_id)
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM policies WHERE tenant_id = ? AND id = ?", (tenant_id, policy_id)
            ).fetchone()
        if row is None:
            raise NotFound(f"tenant {tenant_id!r} has no policy {policy_id!r}")
        return _policy(row)

    def delete(self, tenant_id: str, policy_id: str) -> None:
        check_tenant(tenant_id)
        with self._lock, self._db:
            deleted = self._db.execute(
                "DELETE FROM policies WHERE tenant_id = ? AND id = ?", (tenant_id, policy_id)
            ).rowcount
        if not deleted:
            raise NotFound(f"tenant {tenant_id!r} has no policy {policy_id!r}")

    def seed(self, directory: str | Path) -> int:
        """Load ``<directory>/<tenantId>/*.cedar`` for tenants that have no
        policies yet. The file name is the policy name; leading ``//`` comment
        lines become the description."""
        added = 0
        for tenant_dir in sorted(p for p in Path(directory).iterdir() if p.is_dir()):
            if self.list(tenant_dir.name):
                continue
            for file in sorted(tenant_dir.glob("*.cedar")):
                text = file.read_text()
                comments = []
                for line in text.splitlines():
                    if not line.startswith("//"):
                        break
                    comments.append(line[2:].strip())
                self.create(tenant_dir.name, file.stem, text, " ".join(comments))
                added += 1
        return added


def etag(policies: list[Policy]) -> str:
    """Changes whenever the tenant's policy set changes."""
    canonical = json.dumps([(p.id, p.cedar) for p in policies], separators=(",", ":"))
    return '"' + hashlib.sha256(canonical.encode()).hexdigest()[:32] + '"'


def _policy(row: sqlite3.Row) -> Policy:
    return Policy(row["id"], row["tenant_id"], row["name"], row["description"], row["effect"],
                  row["verdict"], row["cedar"], row["created_at"])
