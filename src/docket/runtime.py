"""Runtime SDK — ajanı yalnız imzalı manifestle çalıştıran istemci.

Üç sözleşmenin ikincisi burada kapanır: runtime, registry'den gelen yanıtı
körü körüne kabul etmez. İmzayı, manifest hash'ini ve son kullanma tarihini
kendisi doğrular; doğrulayamazsa ajanı çalıştırmaz.

Registry erişilemezse son doğrulanmış kopya TTL dolana kadar kullanılır.
TTL dolmuşsa çalışma durur — imzasız veya süresi geçmiş manifest asla
çalıştırılmaz.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .grants import GrantError, verify_grant
from .manifest import AgentManifest
from .payload import build_signed_payload
from .signers import HmacSigner, Signer, SignerError

DEFAULT_TIMEOUT = 5.0


class ResolutionError(Exception):
    """Manifest çözülemedi veya doğrulanamadı."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        # HTTP status when the registry answered; None for network and verification failures.
        self.status = status


class AgentFrozen(RuntimeError):
    """Ajan donduruldu: koşu sürdürülemez (fail-closed)."""

    code = "agent_frozen"


@dataclass(frozen=True)
class ResolvedAgent:
    agent: str
    tenant: str
    version: str
    env: str
    manifest: dict
    manifest_hash: str
    signature: str
    expires_at: datetime
    region: str = "default"
    grant: dict | None = None
    # Ham token: çalıştırma katmanı kapsamı her çağrıda yeniden doğrulasın diye tutulur.
    grant_token: str | None = None
    from_cache: bool = False

    @property
    def manifest_obj(self) -> AgentManifest:
        return AgentManifest.model_validate(self.manifest)


def _check_subject(subject_type: str | None, subject: str | None) -> None:
    if (subject is None) != (subject_type is None):
        raise ValueError("subject and subject_type must be sent together")
    if subject_type is not None and subject_type not in ("customer", "employee", "system"):
        raise ValueError("subject_type must be customer, employee or system")


def _default_fetch(url: str, api_key: str, timeout: float) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {api_key}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:  # 404 / 401 / 403
        detail = exc.read().decode("utf-8", "ignore")[:200]
        raise ResolutionError(f"registry {exc.code}: {detail}", status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ResolutionError(f"registry unreachable: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ResolutionError("registry response is not JSON") from exc


def _default_post(url: str, api_key: str, body: dict, timeout: float) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "ignore")[:200]
        raise ResolutionError(f"registry {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ResolutionError(f"registry unreachable: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ResolutionError("registry response is not JSON") from exc


class AgentRuntime:
    """Registry'den imzalı manifest çözer; doğrulanmayan manifesti vermez.

    Örnek:
        runtime = AgentRuntime(
            base_url="http://127.0.0.1:8100",
            api_key="runtime-denizbank",
            signing_key=os.environ["REGISTRY_SIGNING_KEY"],
            tenant="denizbank",
        )
        agent = runtime.resolve("claim-triage", env="prod")
        agent.manifest_obj.purpose
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        signing_key: str = "",
        tenant: str,
        ttl_seconds: int = 300,
        cache_dir: str | Path | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        fetch: Callable[[str, str, float], dict] | None = None,
        verifier: Signer | None = None,
        grant_verifier: Signer | None = None,
        signing_keys: dict[str, str] | None = None,
        key_id: str | None = None,
        post: Callable[[str, str, dict, float], dict] | None = None,
        revocation_ttl_seconds: float = 2.0,
        revocation_max_stale_seconds: float = 30.0,
    ) -> None:
        if verifier is None and not signing_key and not signing_keys:
            raise ResolutionError("verification key cannot be empty")
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._signing_key = signing_key
        # HMAC varsayılan; Cosign gibi asimetrik backend'ler dışarıdan verilir.
        if verifier is not None:
            self._verifier: Signer = verifier
        elif signing_keys:
            # Rotasyon: eski ve yeni anahtarlar birlikte doğrulanır.
            active = key_id or next(iter(signing_keys))
            if active not in signing_keys:
                raise ResolutionError(f"active signing key id is not configured: {active}")
            self._verifier = HmacSigner(signing_keys[active], kid=active, verify_keys=signing_keys)
        else:
            self._verifier = HmacSigner(signing_key)
        # Grant, manifest imzasından ayrı bir anahtarla (ör. Ed25519 public key) doğrulanabilir.
        self._grant_verifier: Signer = grant_verifier or self._verifier
        self.tenant = tenant
        self.ttl_seconds = ttl_seconds
        self.timeout = timeout
        self.cache_dir = Path(cache_dir) if cache_dir else Path.home() / ".cache" / "agent-registry"
        self._fetch = fetch or _default_fetch
        self._post = post or _default_post
        # Dondurma durumu: koşu sırasında her adımda sorulmaz, TTL'li önbellekten okunur.
        self.revocation_ttl_seconds = revocation_ttl_seconds
        self.revocation_max_stale_seconds = revocation_max_stale_seconds
        self._revocation_cursor = 0
        self._frozen: set[str] = set()
        self._revocations_at: float | None = None
        # Hiç başarılı okuma yapılamadıysa "bilinmiyor" sayılan an; max_stale bundan sonra işler.
        self._revocations_unknown_since: float | None = None

    # -- genel ---------------------------------------------------------------

    def resolve(
        self,
        name: str,
        env: str = "prod",
        region: str = "default",
        routing_key: str | None = None,
        *,
        subject_type: str | None = None,
        subject: str | None = None,
        version: str | None = None,
    ) -> ResolvedAgent:
        """İmzalı manifesti çözer. Registry yoksa son geçerli kopyaya düşer.

        With ``version`` the registry is asked for exactly that release. The offline cache is
        neither read nor written then: a caller pinning a version needs the registry's answer now.
        """
        _check_subject(subject_type, subject)
        if version is not None:
            url = self._url(name, env, region, routing_key, subject_type, subject)
            payload = self._fetch(
                f"{url}&version={urllib.parse.quote(version, safe='')}",
                self._api_key,
                self.timeout,
            )
            agent = self._verify(
                payload, expected_agent=name, expected_env=env, expected_region=region
            )
            if agent.version != version:
                raise ResolutionError(f"asked for version {version}, got {agent.version}")
            return agent
        try:
            payload = self._fetch(
                self._url(name, env, region, routing_key, subject_type, subject),
                self._api_key,
                self.timeout,
            )
        except ResolutionError as fetch_error:
            # Önbellek yoksa asıl sebep kaybolmasın: 401 ile "ağ yok" aynı mesaja
            # düşerse saha teşhisi imkânsız hâle gelir.
            try:
                return self._from_cache(name, env, region)
            except ResolutionError as cache_error:
                raise ResolutionError(f"{fetch_error} · {cache_error}") from fetch_error

        agent = self._verify(payload, expected_agent=name, expected_env=env, expected_region=region)
        self._write_cache(name, env, region, payload)
        return agent

    def attest(
        self,
        agent: ResolvedAgent,
        run_id: str | None = None,
        *,
        outcome: str = "unknown",
        error_code: str | None = None,
        cost_usd: float | None = None,
        subject_type: str | None = None,
        subject: str | None = None,
        attempt: int | None = None,
    ) -> dict:
        """Yüklenen sürümü bildirir; kapsama ve başarısızlık metrikleri buradan beslenir.

        ``attempt``: duraklayıp devam eden koşunun parça numarası (aynı ``run_id``, ilk parça 1).
        """
        _check_subject(subject_type, subject)
        run_id = run_id or uuid.uuid4().hex
        body = {
            "version": agent.version,
            "manifest_hash": agent.manifest_hash,
            "env": agent.env,
            "region": agent.region,
            "run_id": run_id,
            "outcome": outcome,
            "error_code": error_code,
            "cost_usd": cost_usd,
        }
        if subject_type is not None:
            body["subject_type"] = subject_type
            body["subject"] = subject
        if attempt is not None:
            body["attempt"] = attempt
        return self._post(self._attest_url(agent.agent), self._api_key, body, self.timeout)

    # -- dondurma (freeze) ---------------------------------------------------

    def refresh_revocations(self) -> int:
        """İmleçten sonraki dondurma olaylarını çeker; dondurulmuş ajan kümesini günceller."""
        payload = self._fetch(
            f"{self.base_url}/v1/revocations?since={self._revocation_cursor}",
            self._api_key,
            self.timeout,
        )
        for change in payload.get("changes") or []:
            # A frozen tool, model or write access is the gateway's to refuse, not an agent freeze.
            if change.get("scope_type") not in (None, "agent"):
                continue
            key = f"{change['tenant']}/{change['name']}"
            if change["frozen"]:
                self._frozen.add(key)
            else:
                self._frozen.discard(key)
        self._revocation_cursor = int(payload.get("cursor", self._revocation_cursor))
        self._revocations_at = time.monotonic()
        return self._revocation_cursor

    def is_frozen(self, agent: str) -> bool:
        """TTL içinde önbellekten yanıtlar.

        İlk çağrıda registry yoksa koşu kesilmez (`resolve` az önce geçti). Ama "bilinmiyor"
        durumu `revocation_max_stale_seconds`ten uzun sürerse fail-closed: dondurma durumu
        hiç öğrenilemediyse ajan süresiz çalışmaya devam edemez. Önbellek bayatlarsa da aynı
        sınır: AgentFrozen.
        """
        key = f"{self.tenant}/{agent}"
        tenant_key = f"{self.tenant}/*"
        now = time.monotonic()
        age = None if self._revocations_at is None else now - self._revocations_at
        if age is None or age >= self.revocation_ttl_seconds:
            try:
                self.refresh_revocations()
                self._revocations_unknown_since = None
            except Exception as exc:  # noqa: BLE001 — ağ hatası kararı aşağıda verilir
                if self._revocations_unknown_since is None:
                    self._revocations_unknown_since = now
                stale = age if age is not None else now - self._revocations_unknown_since
                if stale >= self.revocation_max_stale_seconds:
                    raise AgentFrozen(f"revocation state unknown for {key}: {exc}") from exc
        return key in self._frozen or tenant_key in self._frozen

    def assert_not_frozen(self, agent: str) -> None:
        if self.is_frozen(agent):
            scope = "tenant" if f"{self.tenant}/*" in self._frozen else "agent"
            raise AgentFrozen(
                f"{self.tenant}/{agent} is frozen ({scope} scope): the registry will not resolve it"
            )

    def clear_cache(self, name: str, env: str = "prod") -> None:
        self._cache_path(name, env).unlink(missing_ok=True)

    # -- doğrulama -----------------------------------------------------------

    def _verify(
        self,
        payload: dict,
        *,
        expected_agent: str,
        expected_env: str,
        expected_region: str = "default",
    ) -> ResolvedAgent:
        required = (
            "agent",
            "tenant",
            "version",
            "env",
            "manifest",
            "manifest_hash",
            "signature",
            "expires_at",
        )
        missing = [key for key in required if key not in payload]
        if missing:
            raise ResolutionError(f"resolve response is missing fields: {', '.join(missing)}")

        if payload["agent"] != expected_agent or payload["env"] != expected_env:
            raise ResolutionError("resolve response does not match the requested agent/env")
        if payload.get("region", "default") != expected_region:
            raise ResolutionError("resolve response does not match the requested region")
        if payload["tenant"] != self.tenant:
            raise ResolutionError("resolve response belongs to another tenant")

        try:
            manifest = AgentManifest.model_validate(payload["manifest"])
        except Exception as exc:  # pydantic doğrulama hatası
            raise ResolutionError(f"manifest schema is invalid: {str(exc)[:160]}") from exc

        # İmza yalnız manifest_hash'i kapsar; hash'i manifestten yeniden üretmezsek
        # imza, içeriği değiştirilmiş bir manifesti de doğrular.
        if manifest.sha256() != payload["manifest_hash"]:
            raise ResolutionError("manifest hash does not match the hash in the response")

        # Zarf kimliği ile manifest kimliği birbirine bağlı olmalı: aksi hâlde
        # başka bir ajanın manifesti aynı zarf altında çalıştırılabilir.
        if (
            manifest.agent != payload["agent"]
            or manifest.tenant != payload["tenant"]
            or manifest.version != payload["version"]
        ):
            raise ResolutionError("manifest identity does not match the resolve response")

        signed = build_signed_payload(
            agent=payload["agent"],
            tenant=payload["tenant"],
            version=payload["version"],
            env=payload["env"],
            manifest_hash=payload["manifest_hash"],
            expires_at=payload["expires_at"],
            region=payload.get("region"),
        )
        try:
            self._verifier.verify(signed, payload["signature"])
        except SignerError as exc:
            raise ResolutionError(f"signature verification failed: {exc}") from exc

        try:
            expires_at = datetime.fromisoformat(payload["expires_at"])
        except ValueError as exc:
            raise ResolutionError("expires_at is not a valid timestamp") from exc
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            raise ResolutionError("manifest has expired")

        grant_payload: dict | None = None
        grant_token: str | None = None
        grant = payload.get("grant")
        if grant:
            grant_token = grant.get("token")
            try:
                grant_payload = verify_grant(grant["token"], self._grant_verifier)
            except (GrantError, KeyError, TypeError) as exc:
                raise ResolutionError(f"grant verification failed: {exc}") from exc
            if (
                grant_payload["agent"] != payload["agent"]
                or grant_payload["tenant"] != payload["tenant"]
                or grant_payload["version"] != payload["version"]
                or grant_payload["env"] != payload["env"]
            ):
                raise ResolutionError("grant does not match the resolved manifest")
            if set(grant_payload["scopes"]) != set(manifest.data_scopes):
                raise ResolutionError("grant scopes do not match the manifest")
            if set(grant_payload.get("audience") or []) != set(manifest.tools):
                raise ResolutionError("grant audience does not match the manifest tools")

        return ResolvedAgent(
            agent=payload["agent"],
            tenant=payload["tenant"],
            version=payload["version"],
            env=payload["env"],
            manifest=payload["manifest"],
            manifest_hash=payload["manifest_hash"],
            signature=payload["signature"],
            expires_at=expires_at,
            region=payload.get("region", "default"),
            grant=grant_payload,
            grant_token=grant_token,
        )

    # -- önbellek ------------------------------------------------------------

    def _cache_path(self, name: str, env: str, region: str = "default") -> Path:
        suffix = f"{self.tenant}__{name}__{env}"
        if region != "default":
            suffix += f"__{region}"
        safe = urllib.parse.quote(suffix, safe="")
        return self.cache_dir / f"{safe}.json"

    def _write_cache(self, name: str, env: str, region: str, payload: dict) -> None:
        path = self._cache_path(name, env, region)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)

    def _from_cache(self, name: str, env: str, region: str = "default") -> ResolvedAgent:
        path = self._cache_path(name, env, region)
        if not path.exists():
            raise ResolutionError("registry unreachable and no cached copy available")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ResolutionError("cached copy could not be read") from exc

        # Önbellekteki kopya da aynı doğrulamadan geçer: imza, hash, süre, bölge.
        try:
            agent = self._verify(
                payload, expected_agent=name, expected_env=env, expected_region=region
            )
        except ResolutionError as exc:
            raise ResolutionError(f"cached copy is invalid: {exc}") from exc
        return ResolvedAgent(**{**agent.__dict__, "from_cache": True})

    def _url(
        self,
        name: str,
        env: str,
        region: str = "default",
        routing_key: str | None = None,
        subject_type: str | None = None,
        subject: str | None = None,
    ) -> str:
        url = (
            f"{self.base_url}/v1/agents/{urllib.parse.quote(self.tenant, safe='')}"
            f"/{urllib.parse.quote(name, safe='')}/resolve"
            f"?env={urllib.parse.quote(env, safe='')}"
            f"&region={urllib.parse.quote(region, safe='')}"
        )
        if routing_key:
            url += f"&routing_key={urllib.parse.quote(routing_key, safe='')}"
        if subject_type is not None:
            url += (
                f"&subject_type={urllib.parse.quote(subject_type, safe='')}"
                f"&subject={urllib.parse.quote(subject or '', safe='')}"
            )
        return url

    def _attest_url(self, name: str) -> str:
        return (
            f"{self.base_url}/v1/agents/{urllib.parse.quote(self.tenant, safe='')}"
            f"/{urllib.parse.quote(name, safe='')}/attest"
        )
