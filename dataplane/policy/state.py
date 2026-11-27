"""Per-chat context kept by the policy service.

The orchestrator names a conversation with a chat id; the gateway owns the
tags for it, so a caller can add context but never clear it:

    chats[chat_id] = {"tags": {"internal", "highly-confidential"}, ...}

Tags come from two places: the classification in each tool result's
provenance (recorded by ext_proc as the response passes back), and tags the
caller adds in ``params._meta`` (add-only). Every request in the chat is then
judged against the accumulated set.

A ``sanitize`` block also leaves a one-time grant for (service, tool): the
next call to that tool in the chat is forwarded with its arguments redacted
instead of being blocked again.

State is in memory, per gateway pair. Idle chats expire after ``ttl`` seconds
and the least recently used are dropped beyond ``max_chats``.
"""

from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Callable, Iterable


@dataclass
class _Chat:
    tags: set[str] = field(default_factory=set)
    grants: set[tuple[str, str]] = field(default_factory=set)
    seen: float = 0.0


class ChatStore:
    def __init__(self, ttl: float | None = None, max_chats: int | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.ttl = ttl if ttl is not None else float(os.environ.get("CHAT_TTL_SECONDS", "3600"))
        self.max_chats = max_chats or int(os.environ.get("CHAT_MAX", "10000"))
        self._clock = clock
        self._lock = threading.Lock()
        self._chats: OrderedDict[str, _Chat] = OrderedDict()

    def _chat(self, chat_id: str) -> _Chat:
        """Caller holds the lock."""
        now = self._clock()
        chat = self._chats.pop(chat_id, None)
        if chat is not None and now - chat.seen > self.ttl:
            chat = None
        # Entries move to the end on every access, so the front is the oldest.
        while self._chats and (len(self._chats) >= self.max_chats
                               or now - next(iter(self._chats.values())).seen > self.ttl):
            self._chats.popitem(last=False)
        chat = chat or _Chat()
        chat.seen = now
        self._chats[chat_id] = chat
        return chat

    def tags(self, chat_id: str | None) -> frozenset[str]:
        if not chat_id:
            return frozenset()
        with self._lock:
            return frozenset(self._chat(chat_id).tags)

    def add_tags(self, chat_id: str | None, tags: Iterable[str]) -> None:
        tags = {t.strip().lower() for t in tags if t and t.strip()}
        if not chat_id or not tags:
            return
        with self._lock:
            self._chat(chat_id).tags |= tags

    def grant_retry(self, chat_id: str, service: str, tool: str) -> None:
        with self._lock:
            self._chat(chat_id).grants.add((service, tool))

    def take_retry(self, chat_id: str | None, service: str, tool: str) -> bool:
        """Consume the grant for (service, tool) if there is one."""
        if not chat_id:
            return False
        with self._lock:
            grants = self._chat(chat_id).grants
            if (service, tool) in grants:
                grants.discard((service, tool))
                return True
            return False
