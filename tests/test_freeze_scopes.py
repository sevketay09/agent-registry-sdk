"""Scoped freezes: one tool, one model, all writes; and a registry that does not know scopes."""

from __future__ import annotations

import asyncio

import pytest
from test_gateway_helper import AGENT, KEY, TENANT, _Registry, _token

from docket import AgentRuntime, AsyncGateCheck, GateCheck, HmacSigner


def _row(
    event_id: int,
    scope_type: str,
    value: str | None = None,
    *,
    name: str = AGENT,
    frozen: bool = True,
) -> dict:
    return {
        "id": event_id,
        "tenant": TENANT,
        "name": name,
        "scope_type": scope_type,
        "scope_value": value,
        "frozen": frozen,
    }


def _gate(registry: _Registry, kind: type = GateCheck, **kwargs):
    return kind(
        base_url="http://registry.invalid",
        api_key="k",
        tenant=TENANT,
        agent=AGENT,
        grant_verifier=HmacSigner(KEY),
        fetch=registry.fetch,
        **kwargs,
    )


def _check(gate, kind: str | None = "read", tool: str = "claim_read"):
    decision = gate.check(tool, _token(), kind=kind)
    return decision.status, decision.reason


def test_the_cache_asks_for_every_scope() -> None:
    urls: list[str] = []

    def fetch(url: str, _key: str, _timeout: float) -> dict:
        urls.append(url)
        return {"cursor": 0, "changes": []}

    registry = _Registry()
    registry.fetch = fetch  # type: ignore[method-assign]
    _gate(registry).is_frozen()

    assert urls == ["http://registry.invalid/v1/revocations?scopes=all&since=0"]


@pytest.mark.parametrize("name", [AGENT, "*"])
def test_agent_scope_freezes_everything(name: str) -> None:
    registry = _Registry()
    registry.changes = [_row(1, "agent", name=name)]
    gate = _gate(registry)

    assert gate.is_frozen() is True
    assert _check(gate) == (423, "agent is frozen")
    assert gate.check_model("small").reason == "agent is frozen"


@pytest.mark.parametrize("name", [AGENT, "*"])
def test_tool_scope_freezes_only_that_tool(name: str) -> None:
    registry = _Registry()
    registry.changes = [_row(1, "tool", "claim_read", name=name)]
    gate = _gate(registry)

    assert gate.is_frozen() is False
    assert _check(gate) == (423, "tool is frozen")
    assert gate.check("branch_assign", _token(audience=["branch_assign"]), kind="write").allowed
    assert gate.check_model("claim_read").allowed


@pytest.mark.parametrize("name", [AGENT, "*"])
def test_model_scope_freezes_only_that_model(name: str) -> None:
    registry = _Registry()
    registry.changes = [_row(1, "model", "large", name=name)]
    gate = _gate(registry)

    assert gate.is_frozen() is False
    decision = gate.check_model("large")
    assert (decision.status, decision.reason) == (423, "model is frozen")
    assert gate.check_model("small").allowed
    # Which model is asked for is unknown: it may be the frozen one.
    assert gate.check_model(None).reason == "model is frozen"
    assert _check(gate) == (200, "ok")


@pytest.mark.parametrize("name", [AGENT, "*"])
def test_write_scope_closes_write_egress_and_unknown_kinds(name: str) -> None:
    registry = _Registry()
    registry.changes = [_row(1, "write", name=name)]
    gate = _gate(registry)

    assert gate.is_frozen() is False
    for kind in ("write", "egress", None, "other"):
        assert _check(gate, kind) == (423, "writes are frozen"), kind
    assert _check(gate, "read") == (200, "ok")
    assert gate.check_model("small").allowed


def test_another_agents_rows_change_nothing() -> None:
    registry = _Registry()
    registry.changes = [
        _row(1, "tool", "claim_read", name="other-agent"),
        _row(2, "write", name="other-agent"),
        _row(3, "agent", name="other-agent"),
    ]

    assert _check(_gate(registry), "write") == (200, "ok")


def test_unfreezing_one_scope_leaves_the_others() -> None:
    registry = _Registry()
    registry.changes = [_row(1, "tool", "claim_read"), _row(2, "write")]
    gate = _gate(registry, ttl_seconds=0)
    assert _check(gate, "write") == (423, "tool is frozen")

    registry.changes.append(_row(3, "tool", "claim_read", frozen=False))
    assert _check(gate, "write") == (423, "writes are frozen")
    assert _check(gate, "read") == (200, "ok")


@pytest.mark.parametrize(
    "row", [_row(1, "region", "eu"), _row(1, "tool", None), _row(1, "model", "")]
)
def test_a_scope_that_cannot_be_read_denies_calls_but_is_not_an_agent_freeze(row: dict) -> None:
    registry = _Registry()
    registry.changes = [row]
    gate = _gate(registry)

    assert gate.is_frozen() is False
    assert _check(gate) == (503, "freeze scope is unknown")
    assert gate.check_model("small").status == 503


def test_an_old_registry_without_scope_fields_behaves_as_before() -> None:
    registry = _Registry()
    registry.changes = [{"id": 1, "tenant": TENANT, "name": AGENT, "frozen": True}]
    gate = _gate(registry, ttl_seconds=0)
    assert gate.is_frozen() is True
    assert _check(gate, None) == (423, "agent is frozen")

    registry.changes.append({"id": 2, "tenant": TENANT, "name": AGENT, "frozen": False})
    assert _check(gate, None) == (200, "ok")
    assert gate.check_model("small").allowed


def test_check_model_is_503_when_the_state_is_unknown() -> None:
    registry = _Registry()
    registry.fail = True
    gate = _gate(registry, max_stale_seconds=0)

    assert gate.check_model("small").status == 503


def test_async_gate_applies_the_same_scopes() -> None:
    registry = _Registry()
    registry.changes = [_row(1, "model", "large"), _row(2, "write")]
    gate = _gate(registry, AsyncGateCheck)

    async def run() -> list[str]:
        return [
            (await gate.check("claim_read", _token(), kind="write")).reason,
            (await gate.check("claim_read", _token(), kind="read")).reason,
            (await gate.check_model("large")).reason,
            (await gate.check_model("small")).reason,
        ]

    assert asyncio.run(run()) == ["writes are frozen", "ok", "model is frozen", "ok"]


def test_the_runtime_does_not_read_a_scoped_row_as_an_agent_freeze() -> None:
    registry = _Registry()
    registry.changes = [_row(1, "write"), _row(2, "tool", "claim_read", name="*")]
    runtime = AgentRuntime(
        base_url="http://registry.invalid",
        api_key="k",
        signing_key="s",
        tenant=TENANT,
        fetch=registry.fetch,
    )

    assert runtime.is_frozen(AGENT) is False
