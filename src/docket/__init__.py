"""Ajan kayıt defterinin istemci tarafı: sunucuyu çekmeden sözleşmeyi uygula.

Bu paket, bir ajanı çalıştıran süreçlerin ihtiyacı olan her şeyi taşır:

- `manifest` — manifest şeması ve kanonik sha256
- `runtime` — imzalı resolve, grant doğrulama, TTL önbellek, çevrimdışı çalışma
- `grants` — kapsam bazlı kısa ömürlü grant ve `require_scopes`
- `signing` / `signers` — HMAC ve Ed25519 imzalama, JWKS
- `eval_result` / `eval_attestation` — eval kanıtının doğrulanması ve imzalanması
- `payload` — resolve yanıtının imzalanan gövdesi (sunucuyla tek kaynak)

Sunucu tarafı (FastAPI, Postgres, kapı, denetim) burada yoktur: bir istemci
psycopg ya da FastAPI kurmak zorunda kalmamalı.
"""

from .canonical import artifact_key, canonical_bytes
from .eval_attestation import (
    attestation_body,
    attestation_hash,
    build_attestation,
    verify_attestation,
)
from .eval_result import EvalEvidenceError, EvalResult, SuiteOutcome, parse_eval_result
from .gateway import AsyncGateCheck, GateCheck, GateDecision
from .grants import GrantError, issue_grant, require_scopes, verify_grant
from .manifest import AgentManifest
from .payload import build_signed_payload
from .revocation import RevocationCache
from .runtime import AgentFrozen, AgentRuntime, ResolutionError, ResolvedAgent
from .signers import HmacSigner, Signer, SignerError, get_signer
from .signing import sign, verify

__version__ = "0.3.0"

__all__ = [
    "AgentManifest",
    "AgentRuntime",
    "AsyncGateCheck",
    "EvalEvidenceError",
    "EvalResult",
    "GateCheck",
    "GateDecision",
    "GrantError",
    "HmacSigner",
    "AgentFrozen",
    "ResolutionError",
    "ResolvedAgent",
    "RevocationCache",
    "Signer",
    "SignerError",
    "SuiteOutcome",
    "artifact_key",
    "attestation_body",
    "attestation_hash",
    "build_attestation",
    "build_signed_payload",
    "canonical_bytes",
    "get_signer",
    "issue_grant",
    "parse_eval_result",
    "require_scopes",
    "sign",
    "verify",
    "verify_attestation",
    "verify_grant",
]
