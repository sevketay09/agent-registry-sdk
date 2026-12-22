# docket-sdk

**The client side of an agent registry — without the server.**

An agent process needs four things from a registry: a manifest it can trust, a scope grant it can
check, evidence it can validate, and an offline path when the registry is down. All four fit in
`pydantic` + `cryptography`. Pulling FastAPI and psycopg into every agent container for that is how
supply chains grow.

```python
from docket import AgentRuntime, HmacSigner

runtime = AgentRuntime(
    base_url="https://registry.internal",
    api_key="runtime-key",
    signing_key=os.environ["REGISTRY_SIGNING_KEY"],
    grant_verifier=HmacSigner(os.environ["GRANT_KEY"]),
    tenant="denizbank",
    cache_dir="/var/lib/agent-cache",
)
agent = runtime.resolve("claim-triage")  # signature verified locally
agent.manifest_hash  # pin it in your logs
agent.grant_token  # re-verify on every tool call
```

## What is in here

- `manifest` — the contract schema and its canonical `sha256`
- `runtime` — signed `resolve`, grant verification, TTL cache, offline fallback, `subject` on resolve/attest
- `gateway` — `GateCheck` for a tool gateway: cached freezes (423), grant/scope check (403), policy context, fail-closed 503; `AsyncGateCheck` for asyncio
- `revocation` — `RevocationCache`, one freeze list shared by many gates
- `grants` — short-lived scope grants, `require_scopes`
- `signing` / `signers` — HMAC and Ed25519 (JWKS included)
- `eval_result` / `eval_attestation` — validate and sign the evidence a registry accepts
- `payload` — the exact bytes the registry signs, so both sides share one implementation

Nothing else. No FastAPI, no psycopg, no registry CLI, no database.

## Package digest

`AgentManifest.package_digest` binds a version to its prompt, skills and code. The packaging tool
computes it; this SDK only carries it and checks the format. For every file of the package take the
POSIX path relative to the package root and the `sha256` hex of its bytes, sort by path, and take
`sha256` of the UTF-8 text made of `<path>\0<hex>\n` lines, prefixed with `sha256:`. Timestamps
and file modes never count.

## Install

```bash
pip install docket-sdk
```

`0.1.1` is on PyPI, published by tag from this repository. It depends on pydantic and
cryptography, nothing else.

## Versioning

The SDK follows the registry's *contract*, not its releases: a field added to a response is a minor
bump, a changed signature or hash input is a major one. `docket-server` depends on this
package and re-exports these names, so `from agent_registry.runtime import AgentRuntime` keeps
working for existing code.

## Status

21 unit tests (`uv run pytest`); `uv run ruff check .` and `uv run mypy src` are clean. The runtime
paths are also exercised end-to-end by `docket-runner`'s 52 tests and the server's 534.

## PyPI

The distribution is **`docket-sdk`** (import `docket`). `0.1.0` is on the index, published by tag
from this repository. Publishing is OIDC-only — `publish.yml` runs on a `v*` tag with `environment: pypi`, no token in the repo — and its
preflight fails early and readably if the version already exists.

The suite it belongs to: `docket-sdk` (this package), `docket-runner` (run under a grant),
`docket-evalkit` (evidence), `docket-server` (the registry itself).
