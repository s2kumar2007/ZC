"""The built-in approval queue: a call that needs a human waits here until an approver decides.

An approval is for one exact call (its run, agent, tool and arguments, as one digest) and works once. If nobody
decides while the agent is waiting, the call is refused but stays in the queue: once approved, the agent may repeat
exactly the same call within `keep` seconds.
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

MAX_PENDING_PER_AGENT = 25
# invisible and direction-changing characters could make an approver read something else than what will run
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def readable(args: object) -> str:
    text = json.dumps(args, indent=2, ensure_ascii=False, default=str)
    return _HIDDEN.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


@dataclass
class Item:
    id: str
    digest: str
    info: dict
    created: float = field(default_factory=time.time)
    status: str = "pending"  # pending | approved | denied
    by: str = ""
    decided: float = 0.0
    event: asyncio.Event = field(default_factory=asyncio.Event)


class ApprovalQueue:
    def __init__(self, wait: float = 45.0, keep: float = 900.0, notify: Callable[[dict], None] | None = None) -> None:
        self.wait = wait
        self.keep = keep
        self.notify = notify
        self.items: dict[str, Item] = {}  # by digest

    def _expire(self) -> None:
        now = time.time()
        for key in [k for k, i in self.items.items() if now - (i.decided or i.created) > self.keep]:
            del self.items[key]

    async def ask(self, digest: str, info: dict) -> tuple[str, str]:
        """Returns (approved | denied | waiting, who decided)."""
        self._expire()
        item = self.items.get(digest)
        if item is None:
            mine = sum(1 for i in self.items.values() if i.status == "pending" and i.info["agent"] == info["agent"])
            if mine >= MAX_PENDING_PER_AGENT:
                return "denied", "the queue limit"
            item = self.items[digest] = Item(secrets.token_hex(8), digest, info)
            if self.notify is not None:
                self.notify({"id": item.id, **info})
        if item.status == "pending":
            try:
                await asyncio.wait_for(item.event.wait(), self.wait)
            except TimeoutError:
                return "waiting", ""
        if item.status == "approved":
            self.items.pop(digest, None)  # one approval, one call
        return item.status, item.by

    def pending(self) -> list[dict]:
        self._expire()
        return [{"id": i.id, "created": i.created, "expires": i.created + self.keep, **i.info}
                for i in self.items.values() if i.status == "pending"]

    def on_new(self, callback: Callable[[dict], None]) -> None:
        """Also call `callback` for every new request."""
        first = self.notify
        self.notify = callback if first is None else lambda info: (first(info), callback(info))

    def decide(self, item_id: str, approve: bool, by: str) -> Item | None:
        """None if the request is gone or someone else has already decided it."""
        self._expire()
        for item in self.items.values():
            if item.id == item_id and item.status == "pending":
                item.status, item.by, item.decided = "approved" if approve else "denied", by, time.time()
                item.event.set()
                return item
        return None


class Webhook:
    """Tells a Slack-compatible incoming webhook that someone is needed. It sends no arguments: they may be
    confidential, and the decision is made in the dashboard after signing in."""

    def __init__(self, url: str, dashboard: str) -> None:
        self.url = url
        self.dashboard = dashboard
        self._tasks: set[asyncio.Task] = set()

    def __call__(self, info: dict) -> None:
        task = asyncio.create_task(self._send(info))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _send(self, info: dict) -> None:
        def safe(value: object) -> str:
            return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")

        text = (f"Dwarpal: `{safe(info['agent'])}` needs approval to run `{safe(info['tool'])}` "
                f"(risk {info['risk']:.2f}). Review it: {self.dashboard}")
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                (await client.post(self.url, json={"text": text})).raise_for_status()
        except httpx.HTTPError as e:  # the URL is a credential: never print it
            print(f"dwarpal: approval alert not delivered ({type(e).__name__})", flush=True)
