"""RevocationCache: one shared poll, one refresh at a time, fail-closed."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_gateway_helper import AGENT, KEY, TENANT, _FakeClock, _Registry, _token

from docket import AgentFrozen, AsyncGateCheck, GateCheck, HmacSigner, RevocationCache

AGENTS = [f"agent-{n}" for n in range(50)]


class _SlowRegistry(_Registry):
    def __init__(self) -> None:
        super().__init__()
        self.running = 0
        self.peak = 0
        self.guard = threading.Lock()

    def fetch(self, url: str, key: str, timeout: float) -> dict:
        with self.guard:
            self.running += 1
            self.peak = max(self.peak, self.running)
        try:
            time.sleep(0.05)
            return super().fetch(url, key, timeout)
        finally:
            with self.guard:
                self.running -= 1


def _cache(registry: _Registry, clock: _FakeClock) -> RevocationCache:
    return RevocationCache(
        base_url="http://registry.invalid", api_key="k", fetch=registry.fetch, clock=clock
    )


def _gates(cache: RevocationCache, kind: type = GateCheck) -> list:
    return [
        kind(tenant=TENANT, agent=a, grant_verifier=HmacSigner(KEY), revocations=cache)
        for a in AGENTS
    ]


def _statuses(gates: list) -> list[int]:
    with ThreadPoolExecutor(len(gates)) as pool:
        return list(pool.map(lambda g: g.check("claim_read", _token(agent=g.agent)).status, gates))


async def _async_statuses(gates: list) -> list[int]:
    decisions = await asyncio.gather(*(g.check("claim_read", _token(agent=g.agent)) for g in gates))
    return [d.status for d in decisions]


def test_fifty_concurrent_agents_cause_one_list_request() -> None:
    registry, clock = _SlowRegistry(), _FakeClock()
    gates = _gates(_cache(registry, clock))

    assert _statuses(gates) == [200] * 50
    assert registry.calls == 1
    clock.advance(6)
    assert _statuses(gates) == [200] * 50
    assert registry.calls == 2
    assert registry.peak == 1


def test_fifty_async_agents_cause_one_list_request_and_do_not_block_the_loop() -> None:
    registry = _SlowRegistry()
    gates = _gates(_cache(registry, _FakeClock()), AsyncGateCheck)

    async def run() -> tuple[list[int], int]:
        ticks = 0
        checks = asyncio.ensure_future(_async_statuses(gates))
        while not checks.done():
            ticks += 1
            await asyncio.sleep(0.005)
        return checks.result(), ticks

    statuses, ticks = asyncio.run(run())

    assert statuses == [200] * 50
    assert registry.calls == 1
    assert ticks > 3


def test_threads_and_the_event_loop_share_one_refresh() -> None:
    registry = _SlowRegistry()
    cache = _cache(registry, _FakeClock())

    async def run() -> list[bool]:
        calls = [asyncio.to_thread(cache.is_frozen, TENANT, AGENT) for _ in range(5)]
        calls += [cache.is_frozen_async(TENANT, AGENT) for _ in range(5)]
        return await asyncio.gather(*calls)

    assert asyncio.run(run()) == [False] * 10
    assert registry.calls == 1


def test_all_agents_fall_to_503_together_when_the_registry_goes_down() -> None:
    registry, clock = _SlowRegistry(), _FakeClock()
    gates = _gates(_cache(registry, clock))
    assert _statuses(gates) == [200] * 50

    registry.fail = True
    clock.advance(29)
    assert _statuses(gates) == [200] * 50
    clock.advance(1)
    assert _statuses(gates) == [503] * 50
    # A failing registry is polled once per wave of callers, not once per agent.
    assert registry.calls == 3
    assert registry.peak == 1


def test_a_cache_that_never_read_the_registry_denies_at_once() -> None:
    registry = _Registry()
    registry.fail = True
    cache = _cache(registry, _FakeClock())

    with pytest.raises(AgentFrozen, match="unknown"):
        cache.is_frozen(TENANT, AGENT)
    assert _statuses(_gates(cache)) == [503] * 50

    registry.fail = False
    assert cache.is_frozen(TENANT, AGENT) is False


def test_async_gate_without_a_cache_decides_like_gate_check() -> None:
    registry = _Registry()
    registry.changes = [{"id": 1, "tenant": TENANT, "name": AGENT, "frozen": True}]
    gate = AsyncGateCheck(
        base_url="http://registry.invalid",
        api_key="k",
        tenant=TENANT,
        agent=AGENT,
        grant_verifier=HmacSigner(KEY),
        fetch=registry.fetch,
    )

    assert asyncio.run(gate.check("claim_read", _token())).status == 423


def test_a_cancelled_caller_does_not_cancel_the_shared_refresh() -> None:
    registry = _SlowRegistry()
    cache = _cache(registry, _FakeClock())

    async def run() -> bool:
        first = asyncio.ensure_future(cache.is_frozen_async(TENANT, AGENT))
        second = asyncio.ensure_future(cache.is_frozen_async(TENANT, AGENT))
        await asyncio.sleep(0.01)
        first.cancel()
        return await second

    assert asyncio.run(run()) is False
    assert registry.calls == 1


def test_freezes_beyond_the_first_page_are_not_skipped() -> None:
    events = [{"id": n, "tenant": TENANT, "name": f"a-{n}", "frozen": True} for n in (1, 2, 3)]

    def fetch(url: str, _key: str, _timeout: float) -> dict:
        since = int(url.rsplit("=", 1)[1])
        return {"cursor": 3, "changes": [e for e in events if e["id"] > since][:2]}

    cache = RevocationCache(base_url="http://registry.invalid", api_key="k", fetch=fetch)

    assert cache.is_frozen(TENANT, "a-3") is True
