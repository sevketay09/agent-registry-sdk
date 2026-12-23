"""Freeze list cache that many gates share: one poller per process, fail-closed."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable

from .runtime import AgentFrozen, _default_fetch

TOOL_FROZEN = "tool is frozen"
MODEL_FROZEN = "model is frozen"
WRITES_FROZEN = "writes are frozen"
AGENT_FROZEN = "agent is frozen"
UNKNOWN_SCOPE = "freeze scope is unknown"


def is_agent_row(change: dict) -> bool:
    """A freeze of the whole agent. A registry without scopes sends no ``scope_type`` at all."""
    return change.get("scope_type") in (None, "agent")


class RevocationCache:
    """TTL cache of ``/v1/revocations``, safe for threads and asyncio.

    A read is fresh for ``ttl_seconds``. After that one caller refreshes while the others wait for
    its result. If the registry cannot be read, the last state is used until it is
    ``max_stale_seconds`` old; after that, and before the first successful read, the state is
    unknown and ``is_frozen`` raises ``AgentFrozen``.

    ``is_frozen`` is about the whole agent only. A freeze of one tool, one model or all writes is
    answered by ``check_tool`` and ``check_model``, which return why a call is refused, or None.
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
        # (tenant/name, scope_type, scope_value)
        self._frozen: frozenset[tuple[str, str, str | None]] = frozenset()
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
        await self._refresh_async()
        return self._lookup(tenant, agent)

    def check_tool(self, tenant: str, agent: str, tool: str, kind: str | None = None) -> str | None:
        """Why this tool call is refused by a freeze, or None. ``kind`` is read, write or egress;
        under a write freeze anything but read is refused. Raises like ``is_frozen``."""
        if self.is_frozen(tenant, agent):
            return AGENT_FROZEN
        return self._tool_reason(tenant, agent, tool, kind)

    async def check_tool_async(
        self, tenant: str, agent: str, tool: str, kind: str | None = None
    ) -> str | None:
        if await self.is_frozen_async(tenant, agent):
            return AGENT_FROZEN
        return self._tool_reason(tenant, agent, tool, kind)

    def check_model(self, tenant: str, agent: str, model: str | None) -> str | None:
        """Why this model call is refused by a freeze, or None. Raises like ``is_frozen``."""
        if self.is_frozen(tenant, agent):
            return AGENT_FROZEN
        return self._model_reason(tenant, agent, model)

    async def check_model_async(self, tenant: str, agent: str, model: str | None) -> str | None:
        if await self.is_frozen_async(tenant, agent):
            return AGENT_FROZEN
        return self._model_reason(tenant, agent, model)

    async def _refresh_async(self) -> None:
        if not self._fresh():
            loop = asyncio.get_running_loop()
            task = self._task
            if task is None or task.done() or task.get_loop() is not loop:
                refresh = asyncio.to_thread(self._refresh, self._attempts)
                task = self._task = loop.create_task(refresh)
            # A cancelled caller must not cancel the refresh the others are waiting for.
            await asyncio.shield(task)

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
                f"{self.base_url}/v1/revocations?scopes=all&since={cursor}",
                self.api_key,
                self.timeout,
            )
            changes = payload.get("changes") or []
            for change in changes:
                kind = "agent" if is_agent_row(change) else str(change["scope_type"])
                value = change.get("scope_value") if kind not in ("agent", "write") else None
                row = (f"{change['tenant']}/{change['name']}", kind, value)
                if change["frozen"]:
                    frozen.add(row)
                else:
                    frozen.discard(row)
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
        return any((key, "agent", None) in frozen for key in self._keys(tenant, agent))

    @staticmethod
    def _keys(tenant: str, agent: str) -> tuple[str, str]:
        return f"{tenant}/{agent}", f"{tenant}/*"

    def _scopes(self, tenant: str, agent: str) -> set[tuple[str, str | None]]:
        """The scoped freezes that apply to this agent. A row that cannot be read refuses every
        call, without making it an agent freeze."""
        keys = self._keys(tenant, agent)
        return {(kind, value) for key, kind, value in self._frozen if key in keys}

    @staticmethod
    def _unreadable(scopes: set[tuple[str, str | None]]) -> bool:
        return any(
            kind not in ("agent", "write") and (kind not in ("tool", "model") or not value)
            for kind, value in scopes
        )

    def _tool_reason(self, tenant: str, agent: str, tool: str, kind: str | None) -> str | None:
        scopes = self._scopes(tenant, agent)
        if ("tool", tool) in scopes:
            return TOOL_FROZEN
        if ("write", None) in scopes and kind != "read":
            return WRITES_FROZEN
        return UNKNOWN_SCOPE if self._unreadable(scopes) else None

    def _model_reason(self, tenant: str, agent: str, model: str | None) -> str | None:
        scopes = self._scopes(tenant, agent)
        # A call that does not say its model may be for a frozen one.
        if ("model", model) in scopes or (not model and any(k == "model" for k, _ in scopes)):
            return MODEL_FROZEN
        return UNKNOWN_SCOPE if self._unreadable(scopes) else None
