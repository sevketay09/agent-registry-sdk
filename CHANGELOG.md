# Changelog

Both releases are published from this repository by tag (`v*`) through PyPI's trusted publisher.

## Unreleased

- **Freeze scopes** — `RevocationCache` reads `/v1/revocations?scopes=all`. A frozen tool, model or
  all writes is refused with 423 (`tool is frozen`, `model is frozen`, `writes are frozen`) without
  freezing the agent. `GateCheck.check(..., kind=)` takes the tool's kind: under a write freeze only
  `read` runs, so an unset kind is refused. New `check_model(model)` on the gates, and
  `check_tool` / `check_model` on the cache. A registry without scopes behaves as before.
- **`AgentManifest.input_schema` and `.limits`** (`max_seconds`, `max_steps`) — optional, absent
  from the canonical JSON when unset. The schema must be valid Draft 2020-12, at most 64 KiB, with
  no `null` object values and no reference outside itself. Needs `jsonschema`.
- **`AgentRuntime.attest(..., attempt=)`** — the part number of a run that paused and continued under
  the same `run_id`; left out of the request when unset.

## 0.3.0

- **`AgentManifest.package_digest`** — optional `sha256:` + 64 lowercase hex, absent from the
  canonical JSON when unset. `content_digest` is deprecated: it behaves as before, and when both are
  set they must be equal. Read `effective_package_digest` to get whichever is present.
- **`RevocationCache`** — one freeze list shared by many gates (`GateCheck(..., revocations=)`), one
  refresh at a time across threads and asyncio. A shared cache denies (503) until its first
  successful read; a gate without one behaves as before.
- **`AsyncGateCheck`** — the same decisions with `async check(...)`.
- **Fix:** the gate no longer skips freeze events when there are more than one page of them.
- **`AgentRuntime.resolve(..., version=)`** pins a release (no offline cache), and
  `ResolutionError.status` carries the registry's HTTP status.

## 0.2.0

- **`docket.gateway.GateCheck`** — reference helper for a tool gateway. TTL-cached
  `/v1/revocations` with a fail-closed `max_stale_seconds` (503), signed grant verification with
  the tool name as audience and required scopes (403), and the policy context (`tainted`,
  `batch_records`, `pilot_group`, `approval_ids`, plus `tenant`/`agent`/`tool`/`scopes`/`subject`)
  handed to a caller-supplied `decide(context)` (403 `policy denied`). A frozen agent or tenant
  answers 423. No policy engine, no taint detection; decisions are
  `GateDecision(allowed, reason, status, context)`.
- **`subject` on the client:** `AgentRuntime.resolve(..., subject_type=..., subject=...)` sends
  query parameters and `AgentRuntime.attest(..., subject_type=..., subject=...)` adds them to the
  body; a half subject or an unknown type raises `ValueError` before any request. Omitting both
  sends nothing.

## 0.1.5

- **Manifest schema follows the target architecture:** three optional fields, `allowed_callers` (the
  systems allowed to invoke the agent), `pilot_groups` (rule 7's pilot cohort) and `cloud_allowed`
  (explicit permission to use a `cloud`-provider model). All three are absent from the canonical
  JSON unless written, so existing manifests keep their hash and signature; an empty
  `allowed_callers`/`pilot_groups` list is rejected instead of meaning "nobody may call".
- The TypeScript verifier's manifest type gains the same optional fields; the canonical-hash
  contract is unchanged.

## 0.1.4

- **`is_frozen` no longer stays fail-open forever when the registry is unreachable from the start.**
  The first failed revocation poll after `resolve` still lets the run continue, as documented; but
  "revocation state unknown" now starts a clock, and once it passes `revocation_max_stale_seconds`
  the runtime raises `AgentFrozen`. Previously only a *stale cache* failed closed: a process that
  resolved before the registry went down and never polled revocations successfully ran indefinitely
  with the freeze switch unenforced — the opposite of what `docs/threat-model.md` §5 promised.

## 0.1.3

Docs only. The README claimed the server runs 501 tests; it runs 534. PyPI renders this README as the
project description, so the fix needed a release to be visible.

## 0.1.2

- `AgentManifest.skills` — a manifest can now declare the packaged capabilities it uses, and the
  registry's gate checks them like tools. Empty `skills` is kept out of `canonical_json`, so every
  manifest written before this release keeps its hash and its signature (the test pins the 0.1.1 hash).

## 0.1.1

Metadata only — no code change. The 0.1.0 uploads carried no project links, so an installer
landing on PyPI had no path back to the source, the issues, or the docs. Added `[project.urls]`,
classifiers, keywords, and this file.

## 0.1.0

First public release. Client contract: verify a signed manifest, hold a scope grant, validate eval evidence. Imports as `docket`.
