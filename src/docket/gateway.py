"""Geçit uyum paketi: her araç çağrısında dondurma ve grant zorlaması.

Politika motoru ya da taint tespiti bu paketin işi değil. `GateCheck` karar vermez;
kararın dayanacağı kanıtı toplar ve fail-closed sınırı uygular:

1. ``/v1/revocations`` delta'sını TTL'li önbellekten okur; registry'ye ulaşılamazsa
   ``revocation_max_stale_seconds`` dolunca reddeder,
2. imzalı grant'ı doğrular (audience = araç adı) ve aracın istediği kapsamları denetler,
3. çağrı bağlamını (``tainted``, ``batch_records``, ``pilot_group``, ``approval_ids``)
   çağıranın verdiği karar fonksiyonuna (politika motoru) geçirir.

Durum kodları: dondurulmuş ajan 423, grant/kapsam/karar reddi 403, dondurma durumu
bilinmiyor 503. Önbellek zamanı ``clock`` ile ölçülür; testte sahte saat verilebilir.

One gateway serving many agents passes one shared ``RevocationCache`` to all its gates;
``AsyncGateCheck`` is the same gate for asyncio services.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .grants import GrantError, require_scopes, verify_grant
from .revocation import UNKNOWN_SCOPE, RevocationCache
from .runtime import AgentFrozen
from .signers import Signer

POLICY_CONTEXT_KEYS = ("tainted", "batch_records", "pilot_group", "approval_ids")


@dataclass(frozen=True)
class GateDecision:
    """Tek araç çağrısı için karar; ``context`` politika motoruna verilen bağlamdır."""

    allowed: bool
    reason: str
    status: int
    context: dict[str, Any] = field(default_factory=dict)


class _Gate:
    def __init__(
        self,
        *,
        base_url: str = "",
        api_key: str = "",
        tenant: str,
        agent: str,
        grant_verifier: Signer,
        ttl_seconds: float = 5.0,
        max_stale_seconds: float = 30.0,
        timeout: float = 5.0,
        fetch: Callable[[str, str, float], dict] | None = None,
        clock: Callable[[], float] = time.monotonic,
        revocations: RevocationCache | None = None,
    ) -> None:
        """With ``revocations`` the registry and timing arguments are the cache's, not ours."""
        if revocations is None:
            if not base_url or not api_key:
                raise ValueError("base_url and api_key are required without a RevocationCache")
            revocations = RevocationCache(
                base_url=base_url,
                api_key=api_key,
                ttl_seconds=ttl_seconds,
                max_stale_seconds=max_stale_seconds,
                timeout=timeout,
                fetch=fetch,
                clock=clock,
            )
            revocations._grace_before_first_read = True
        self.revocations = revocations
        self.tenant = tenant
        self.agent = agent
        self.grant_verifier = grant_verifier

    def _context(self, tool: str, incoming: dict[str, Any] | None) -> dict[str, Any]:
        base: dict[str, Any] = {
            "tenant": self.tenant,
            "agent": self.agent,
            "tool": tool,
            "subject": None,
        }
        incoming = incoming or {}
        for key in (*POLICY_CONTEXT_KEYS, "subject"):
            if key in incoming:
                base[key] = incoming[key]
        return base

    def _refusal(self, reason: str, base: dict[str, Any]) -> GateDecision:
        return GateDecision(False, reason, 503 if reason == UNKNOWN_SCOPE else 423, base)

    def _model_verdict(self, model: str | None, reason: str | None) -> GateDecision:
        base = {"tenant": self.tenant, "agent": self.agent, "model": model}
        return self._refusal(reason, base) if reason else GateDecision(True, "ok", 200, base)

    def _unknown_model(self, model: str | None, exc: AgentFrozen) -> GateDecision:
        base = {"tenant": self.tenant, "agent": self.agent, "model": model}
        return GateDecision(False, str(exc), 503, base)

    def _judge(
        self,
        frozen: str | None,
        base: dict[str, Any],
        grant_token: str,
        required_scopes: tuple[str, ...] | list[str],
        decide: Callable[[dict[str, Any]], bool | None] | None,
    ) -> GateDecision:
        if frozen:
            return self._refusal(frozen, base)

        try:
            grant = verify_grant(grant_token, self.grant_verifier, audience=base["tool"])
            require_scopes(grant, *required_scopes)
        except GrantError as exc:
            return GateDecision(False, str(exc), 403, base)
        if grant.get("tenant") != self.tenant or grant.get("agent") != self.agent:
            return GateDecision(False, "grant is for another agent or tenant", 403, base)
        base["scopes"] = sorted(grant.get("scopes") or [])

        if decide is not None:
            verdict = decide(dict(base))
            if verdict is False:
                return GateDecision(False, "policy denied", 403, base)
        return GateDecision(True, "ok", 200, base)


class GateCheck(_Gate):
    """Dondurma + grant zorlayan, politika motoruna bağlam veren referans geçit yardımcısı."""

    def is_frozen(self) -> bool:
        """Ajan (ya da kiracısı) dondurulmuş mu; durum bilinmiyorsa AgentFrozen."""
        return self.revocations.is_frozen(self.tenant, self.agent)

    def check_model(self, model: str | None) -> GateDecision:
        """May this model be called now? Freeze only: a model call carries no grant."""
        try:
            reason = self.revocations.check_model(self.tenant, self.agent, model)
        except AgentFrozen as exc:
            return self._unknown_model(model, exc)
        return self._model_verdict(model, reason)

    def check(
        self,
        tool: str,
        grant_token: str,
        *,
        kind: str | None = None,
        required_scopes: tuple[str, ...] | list[str] = (),
        context: dict[str, Any] | None = None,
        decide: Callable[[dict[str, Any]], bool | None] | None = None,
    ) -> GateDecision:
        """Bir araç çağrısını denetler; ``decide`` verilirse bağlamı ona geçirir.

        ``kind`` (read, write, egress) is read by a write freeze; unset counts as a write."""
        base = self._context(tool, context)
        try:
            frozen = self.revocations.check_tool(self.tenant, self.agent, tool, kind)
        except AgentFrozen as exc:
            return GateDecision(False, str(exc), 503, base)
        return self._judge(frozen, base, grant_token, required_scopes, decide)


class AsyncGateCheck(_Gate):
    """``GateCheck`` for asyncio: the registry is polled off the event loop."""

    async def is_frozen(self) -> bool:
        return await self.revocations.is_frozen_async(self.tenant, self.agent)

    async def check_model(self, model: str | None) -> GateDecision:
        try:
            reason = await self.revocations.check_model_async(self.tenant, self.agent, model)
        except AgentFrozen as exc:
            return self._unknown_model(model, exc)
        return self._model_verdict(model, reason)

    async def check(
        self,
        tool: str,
        grant_token: str,
        *,
        kind: str | None = None,
        required_scopes: tuple[str, ...] | list[str] = (),
        context: dict[str, Any] | None = None,
        decide: Callable[[dict[str, Any]], bool | None] | None = None,
    ) -> GateDecision:
        base = self._context(tool, context)
        try:
            frozen = await self.revocations.check_tool_async(self.tenant, self.agent, tool, kind)
        except AgentFrozen as exc:
            return GateDecision(False, str(exc), 503, base)
        return self._judge(frozen, base, grant_token, required_scopes, decide)
