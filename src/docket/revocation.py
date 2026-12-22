"""Freeze list cache that many gates share: one poller per process, fail-closed."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable

from .runtime import AgentFrozen, _default_fetch


class RevocationCache:
    """TTL cache of ``/v1/revocations``, safe for threads and asyncio.

    A read is fresh for ``ttl_seconds``. After that one caller refreshes while the others wait for
    its result. If the registry cannot be read, the last state is used until it is
    ``max_stale_seconds`` old; after that, and before the first successful read, the state is
    unknown and ``is_frozen`` raises ``AgentFrozen``.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        ttl_seconds: float = 5.0,
        max_stale_seconds: float = 30.0,
        timeout: float = 5.0,
        fetch: Callable[[str, str, float], dict] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.ttl_seconds = ttl_seconds
        self.max_stale_seconds = max_stale_seconds
        self.timeout = timeout
        self._fetch = fetch or _default_fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._task: asyncio.Task[None] | None = None
        self._attempts = 0
        self._cursor = 0
        self._frozen: frozenset[str] = frozenset()
        self._at: float | None = None
        self._failing_since: float | None = None
        # Only a plain GateCheck sets this: it has always allowed calls for max_stale_seconds
        # when the registry is unreachable from the start.
        self._grace_before_first_read = False

    def is_frozen(self, tenant: str, agent: str) -> bool:
        """Is the agent or its tenant frozen? Raises ``AgentFrozen`` when that is unknown."""
        if not self._fresh():
            self._refresh(self._attempts)
        return self._lookup(tenant, agent)

    async def is_frozen_async(self, tenant: str, agent: str) -> bool:
        """``is_frozen`` without blocking the event loop."""
        if not self._fresh():
            loop = asyncio.get_running_loop()
            task = self._task
            if task is None or task.done() or task.get_loop() is not loop:
                refresh = asyncio.to_thread(self._refresh, self._attempts)
                task = self._task = loop.create_task(refresh)
            # A cancelled caller must not cancel the refresh the others are waiting for.
            await asyncio.shield(task)
        return self._lookup(tenant, agent)

    def _fresh(self) -> bool:
        return self._at is not None and self._clock() - self._at < self.ttl_seconds

    def _refresh(self, seen: int) -> None:
        """Poll once, unless another attempt finished since the caller saw ``seen`` attempts."""
        with self._lock:
            if seen != self._attempts or self._fresh():
                return
            try:
                self._poll()
                self._failing_since = None
            except Exception:  # noqa: BLE001 — any failure leaves the state stale
                if self._failing_since is None:
                    self._failing_since = self._clock()
            finally:
                self._attempts += 1

    def _poll(self) -> None:
        frozen = set(self._frozen)
        cursor = self._cursor
        while True:
            payload = self._fetch(
                f"{self.base_url}/v1/revocations?since={cursor}", self.api_key, self.timeout
            )
            changes = payload.get("changes") or []
            for change in changes:
                key = f"{change['tenant']}/{change['name']}"
                if change["frozen"]:
                    frozen.add(key)
                else:
                    frozen.discard(key)
            head = int(payload.get("cursor", cursor))
            # The registry returns one page but reports the newest id: keep reading up to it.
            last = int(changes[-1].get("id", head)) if changes else head
            if not cursor < last < head:
                break
            cursor = last
        self._frozen, self._cursor, self._at = frozenset(frozen), head, self._clock()

    def _lookup(self, tenant: str, agent: str) -> bool:
        if not self._fresh():
            since = self._at
            if since is None and self._grace_before_first_read:
                since = self._failing_since
            if since is None or self._clock() - since >= self.max_stale_seconds:
                raise AgentFrozen("revocation state unknown: registry unreachable")
        frozen = self._frozen
        return f"{tenant}/{agent}" in frozen or f"{tenant}/*" in frozen
