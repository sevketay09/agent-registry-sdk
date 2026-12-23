"""Ajan manifesti: şema, doğrulama ve değişmez hash."""

import hashlib
import json
import re
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{2,62}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
PACKAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_INPUT_SCHEMA_BYTES = 64 * 1024


def _check_schema_node(node: Any) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            # exclude_none would drop the key from the canonical JSON and change the schema.
            if value is None:
                raise ValueError(f"input_schema: '{key}' is null")
            # A remote reference would make every validator fetch a URL nobody signed.
            if key in ("$ref", "$dynamicRef") and isinstance(value, str) and value[:1] != "#":
                raise ValueError(f"input_schema: {key} must stay inside the schema ('#...')")
            _check_schema_node(value)
    elif isinstance(node, list):
        for item in node:
            _check_schema_node(item)


class RunLimits(BaseModel):
    """Upper bounds of one run; the platform's own limits still apply."""

    model_config = ConfigDict(extra="forbid")

    max_seconds: int | None = Field(default=None, ge=1, le=86400, strict=True)
    max_steps: int | None = Field(default=None, ge=1, le=200, strict=True)

    @model_validator(mode="after")
    def _not_empty(self) -> "RunLimits":
        if self.max_seconds is None and self.max_steps is None:
            raise ValueError("limits: omit the field instead of writing an empty object")
        return self


class ModelPolicy(BaseModel):
    primary: str = Field(min_length=1)
    escalate_to: str | None = None
    budget_usd_per_task: float = Field(gt=0)
    max_latency_p95_ms: int = Field(gt=0)


class EvalSpec(BaseModel):
    suite: str = Field(min_length=1)
    min_success_rate: float = Field(ge=0.0, le=1.0)
    must_pass: list[str] = Field(default_factory=list)


class SLASpec(BaseModel):
    availability: float = Field(ge=0.0, le=100.0)
    fallback: str = Field(min_length=1)


class AgentManifest(BaseModel):
    """Bir ajan sürümünün sözleşmesi. Değişmez: yeni sürüm = yeni manifest."""

    agent: str
    version: str
    owner: str = Field(min_length=1)
    tenant: str = Field(min_length=1)
    purpose: str = Field(min_length=10)
    model_policy: ModelPolicy
    tools: list[str] = Field(default_factory=list)
    # Ajanın kullandığı paketlenmiş yetenekler (skill kataloğu). Tool'dan farkı: skill bir
    # araç değil, araçları ve istemleri bir araya getiren bir sözleşme parçası.
    # `None` — boş liste değil: boş liste telde ve kanonik JSON'da hiç görünmemeli, yoksa
    # alanın sonradan eklenmesi mevcut sürümlerin hash'ini değiştirir.
    skills: list[str] | None = None
    data_scopes: list[str] = Field(default_factory=list)
    evals: EvalSpec
    human_gate: str | None = None
    # Çağırmaya izinli sistemler (doküman: "manifestteki izinli çağıranlar listesi"). Registry
    # alanı taşır ve katalogdaki `callers` kayıtlarına karşı denetler; uymayı gateway zorlar.
    # Boş liste yasak: "listeyi yazdım ama boş" = "kimse çağıramaz" demek olurdu; alanı hiç
    # yazmamak "kısıt ilan edilmedi" anlamına gelir ve kanonik JSON'da görünmez.
    allowed_callers: list[str] | None = None
    # Pilot aşamasındaki ajanı yalnız bu gruplar kullanabilir (doküman: Kural 7).
    pilot_groups: list[str] | None = None
    # Prompt/skill/code content lock. Optional so old manifests keep their canonical hash;
    # when present the eval gate requires the eval evidence to carry the same digest.
    package_digest: str | None = None
    # Deprecated name of package_digest. Kept unchanged because stored manifests may carry it.
    content_digest: str | None = None
    skill_digests: dict[str, str] | None = None
    # "Buluta çıkabilir" izni: cloud sağlayıcılı model kullanacak ajan bunu açıkça taşımak
    # zorunda. `None` = izin yok; `True` = izinli. Kanonik JSON'da yalnız True görünür, yani
    # alanı hiç yazmamış eski sürümlerin hash'i değişmez.
    cloud_allowed: bool | None = None
    # JSON Schema (Draft 2020-12) of a run's input, and the run's limits. Both optional: an
    # unset field is absent from the canonical JSON, so old hashes stay.
    input_schema: dict[str, Any] | None = None
    limits: RunLimits | None = None
    sla: SLASpec
    retirement: str | None = None

    @field_validator("agent")
    @classmethod
    def _agent_name(cls, v: str) -> str:
        if not NAME_RE.match(v):
            raise ValueError("agent name must match ^[a-z][a-z0-9-]{2,62}$")
        return v

    @field_validator("version")
    @classmethod
    def _semver(cls, v: str) -> str:
        if not SEMVER_RE.match(v):
            raise ValueError("version must be semver, e.g. 2.3.1")
        return v

    @field_validator("package_digest")
    @classmethod
    def _digest_format(cls, v: str | None) -> str | None:
        if v is not None and not PACKAGE_DIGEST_RE.fullmatch(v):
            raise ValueError("package_digest must be 'sha256:' + 64 lowercase hex characters")
        return v

    @field_validator("input_schema")
    @classmethod
    def _valid_schema(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is None:
            return None
        try:
            body = json.dumps(v, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if len(body) > MAX_INPUT_SCHEMA_BYTES:
                raise ValueError(f"input_schema is larger than {MAX_INPUT_SCHEMA_BYTES} bytes")
            _check_schema_node(v)
            Draft202012Validator.check_schema(v)
        except SchemaError as exc:
            message = f"input_schema is not a valid JSON Schema: {exc.message[:200]}"
            raise ValueError(message) from exc
        except RecursionError as exc:
            raise ValueError("input_schema is nested too deeply") from exc
        except TypeError as exc:
            raise ValueError("input_schema is not JSON") from exc
        return v

    @model_validator(mode="after")
    def _digests_agree(self) -> "AgentManifest":
        if self.package_digest and self.content_digest not in (None, self.package_digest):
            raise ValueError("content_digest differs from package_digest")
        return self

    @property
    def effective_package_digest(self) -> str | None:
        return self.package_digest or self.content_digest

    @field_validator("allowed_callers", "pilot_groups")
    @classmethod
    def _non_empty_unique(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        if not v:
            raise ValueError("omit the field instead of writing an empty list")
        if len(set(v)) != len(v):
            raise ValueError("duplicate entry")
        return v

    @field_validator("tools", "skills", "data_scopes")
    @classmethod
    def _unique(cls, v: list[str] | None) -> list[str] | None:
        if v is not None and len(set(v)) != len(v):
            raise ValueError("duplicate entry")
        return v

    @field_validator("skills")
    @classmethod
    def _empty_skills_are_absent(cls, v: list[str] | None) -> list[str] | None:
        # Only `skills` may be None. `tools: []` stays a list, the same as leaving it out.
        return v or None

    def canonical_json(self) -> str:
        """İmza ve hash için kanonik gösterim."""
        payload = self.model_dump(mode="json", exclude_none=True)
        # Boş `skills` kanonik JSON'a girmez: alanın sonradan eklenmesi, alanı hiç yazmamış
        # mevcut sürümlerin hash'ini ve imzasını değiştirmemeli.
        if not payload.get("skills"):
            payload.pop("skills", None)
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def sha256(self) -> str:
        return "sha256:" + hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()
