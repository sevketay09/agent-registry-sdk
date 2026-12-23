"""İstemci sözleşmesi: manifest, imza, grant, resolve, eval kanıtı.

Bu testler sunucuyu hiç çalıştırmaz — paketin varlık sebebi de bu.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from docket import (
    AgentManifest,
    AgentRuntime,
    GrantError,
    HmacSigner,
    ResolutionError,
    build_attestation,
    build_signed_payload,
    issue_grant,
    parse_eval_result,
    require_scopes,
    sign,
    verify,
    verify_attestation,
    verify_grant,
)
from docket.payload import build_signed_payload as payload_from_module

KEY = "sdk-test-key-with-enough-entropy"
TENANT = "denizbank"

MANIFEST = {
    "agent": "claim-triage",
    "version": "2.3.1",
    "owner": "hasar-operasyon",
    "tenant": TENANT,
    "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
    "model_policy": {
        "primary": "small-classifier",
        "budget_usd_per_task": 0.25,
        "max_latency_p95_ms": 1500,
    },
    "tools": ["policy_lookup", "claim_read", "branch_assign"],
    "data_scopes": ["claims:read", "branches:read", "branches:write"],
    "evals": {"suite": "triage", "min_success_rate": 0.9, "must_pass": ["regression-core"]},
    "sla": {"availability": 99.5, "fallback": "queue-for-human"},
}


def manifest() -> AgentManifest:
    return AgentManifest.model_validate(MANIFEST)


def test_manifest_hash_is_stable_and_order_independent() -> None:
    assert manifest().sha256() == AgentManifest.model_validate(MANIFEST).sha256()
    assert manifest().sha256().startswith("sha256:")


def test_skills_are_optional_and_unique() -> None:
    assert manifest().skills is None
    # Boş liste `None`'a iner: telde görünmez, hash'i değiştirmez.
    assert AgentManifest.model_validate({**MANIFEST, "skills": []}).skills is None
    with_skills = AgentManifest.model_validate({**MANIFEST, "skills": ["claim-brief", "kb-answer"]})
    assert with_skills.skills == ["claim-brief", "kb-answer"]
    with pytest.raises(ValueError, match="duplicate"):
        AgentManifest.model_validate({**MANIFEST, "skills": ["claim-brief", "claim-brief"]})


def test_a_manifest_without_skills_hashes_exactly_as_it_did_before() -> None:
    """Alanın eklenmesi mevcut sürümlerin imzasını geçersiz kılmamalı.

    Hash 0.1.1'de yayımlanan kodla birebir aynı: boş `skills` kanonik JSON'a hiç girmez.
    Bu sayı sabit — bilerek çivilendi, çünkü kırılırsa sahada imzalı manifestler doğrulanamaz.
    """
    assert manifest().sha256() == (
        "sha256:29133af36d4a5891ba304b969a6bc33674ecfc19d078dc8cb7f696eb2040cdd4"
    )
    assert "skills" not in manifest().canonical_json()


def test_declared_skills_are_part_of_the_contract() -> None:
    with_skills = AgentManifest.model_validate({**MANIFEST, "skills": ["claim-brief"]})
    assert '"skills":["claim-brief"]' in with_skills.canonical_json()
    assert with_skills.sha256() != manifest().sha256()


def test_manifest_rejects_a_bad_name() -> None:
    bad = dict(MANIFEST, agent="Claim_Triage")
    with pytest.raises(ValueError, match="agent name"):
        AgentManifest.model_validate(bad)


def test_hmac_roundtrip_and_tamper_detection() -> None:
    signer = HmacSigner(KEY)
    signature = sign("payload", KEY)

    assert signer.verify("payload", signature) is None  # sessiz başarı
    with pytest.raises(Exception, match="does not match"):
        signer.verify("payload!", signature)
    verify("payload", signature, KEY)  # raises on mismatch
    with pytest.raises(Exception, match="does not match"):
        verify("payload!", signature, KEY)


def test_grant_roundtrip_and_scope_check() -> None:
    signer = HmacSigner(KEY)
    grant = issue_grant(
        signer=signer,
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        scopes=["claims:read"],
        audience=["claim_read"],
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
    )

    payload = verify_grant(grant["token"], signer, audience="claim_read")
    require_scopes(payload, "claims:read")
    with pytest.raises(GrantError, match="missing scopes"):
        require_scopes(payload, "branches:write")


def test_expired_grant_is_rejected() -> None:
    signer = HmacSigner(KEY)
    grant = issue_grant(
        signer=signer,
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        scopes=["claims:read"],
        audience=[],
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
    )
    with pytest.raises(GrantError, match="expired"):
        verify_grant(grant["token"], signer)


def _envelope() -> dict:
    expires_at = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    body = build_signed_payload(
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        manifest_hash=manifest().sha256(),
        expires_at=expires_at,
    )
    return {
        "agent": "claim-triage",
        "tenant": TENANT,
        "version": "2.3.1",
        "env": "prod",
        "manifest": MANIFEST,
        "manifest_hash": manifest().sha256(),
        "signature": sign(body, KEY),
        "expires_at": expires_at,
    }


def test_payload_builder_is_shared_with_the_server() -> None:
    kwargs = dict(
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        manifest_hash="sha256:" + "a" * 64,
        expires_at="2026-12-03T10:00:00+00:00",
        region="eu-1",
    )
    assert build_signed_payload(**kwargs) == payload_from_module(**kwargs)


def test_resolve_verifies_the_signature_and_exposes_a_grant_token(tmp_path) -> None:
    grant = issue_grant(
        signer=HmacSigner(KEY),
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        scopes=MANIFEST["data_scopes"],
        audience=MANIFEST["tools"],
        expires_at=datetime.now(UTC) + timedelta(seconds=300),
    )
    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        grant_verifier=HmacSigner(KEY),
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=lambda *_: {**_envelope(), "grant": grant},
    )

    agent = runtime.resolve("claim-triage")
    assert agent.version == "2.3.1"
    assert agent.grant_token == grant["token"]
    assert agent.grant["scopes"] == sorted(MANIFEST["data_scopes"])


def test_resolve_rejects_a_tampered_envelope(tmp_path) -> None:
    payload = _envelope()
    payload["expires_at"] = "2030-01-01T00:00:00+00:00"  # kimlik alanları aynı, imza artık tutmaz
    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=lambda *_: payload,
    )

    with pytest.raises(ResolutionError, match="signature"):
        runtime.resolve("claim-triage")


def test_eval_result_is_validated_and_signed() -> None:
    payload = {
        "suite": "triage",
        "success_rate": 0.947,
        "total_cases": 300,
        "dataset_hash": "sha256:" + "a" * 64,
        "harness_version": "evalkit-1.0.0",
        "started_at": "2026-12-01T09:00:00+00:00",
        "finished_at": "2026-12-01T09:30:00+00:00",
        "suites": {"regression-core": {"passed": True, "success_rate": 0.95, "total_cases": 300}},
    }

    assert parse_eval_result(payload).total_cases == 300

    signed = dict(payload, attestation=build_attestation(payload, HmacSigner(KEY)))
    verify_attestation(signed, HmacSigner(KEY), required=True)
    with pytest.raises(Exception, match="does not cover"):
        verify_attestation(dict(signed, success_rate=0.1), HmacSigner(KEY), required=True)


def test_inconsistent_evidence_is_rejected() -> None:
    with pytest.raises(Exception, match="add up"):
        parse_eval_result(
            {
                "suite": "triage",
                "success_rate": 0.9,
                "total_cases": 10,
                "dataset_hash": "sha256:" + "a" * 64,
                "harness_version": "v1",
                "started_at": "2026-12-01T09:00:00+00:00",
                "finished_at": "2026-12-01T09:30:00+00:00",
                "suites": {"a": {"passed": True, "success_rate": 0.9, "total_cases": 4}},
            }
        )


def test_resolve_sends_the_subject_as_query_parameters(tmp_path) -> None:
    seen: dict[str, str] = {}

    def fetch(url: str, _key: str, _timeout: float) -> dict:
        seen["url"] = url
        return _envelope()

    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=fetch,
    )

    runtime.resolve("claim-triage", subject_type="customer", subject="cust 4711")

    assert "subject_type=customer" in seen["url"]
    assert "subject=cust%204711" in seen["url"]


def test_attest_carries_the_subject_when_given(tmp_path) -> None:
    seen: dict = {}

    def post(url: str, _key: str, body: dict, _timeout: float) -> dict:
        seen["url"] = url
        seen["body"] = body
        return {"recorded": True}

    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=lambda *_: _envelope(),
        post=post,
    )
    agent = runtime.resolve("claim-triage")
    runtime.attest(agent, "run-1", subject_type="employee", subject="emp-42")

    assert seen["url"].endswith("/attest")
    assert seen["body"]["subject_type"] == "employee"
    assert seen["body"]["subject"] == "emp-42"
    assert "token" not in seen["body"]


def test_attest_without_subject_omits_the_fields(tmp_path) -> None:
    seen: dict = {}

    def post(_url: str, _key: str, body: dict, _timeout: float) -> dict:
        seen["body"] = body
        return {"recorded": True}

    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=lambda *_: _envelope(),
        post=post,
    )
    runtime.attest(runtime.resolve("claim-triage"), "run-1")

    assert "subject" not in seen["body"]
    assert "subject_type" not in seen["body"]


def test_a_half_subject_is_refused_before_any_request(tmp_path) -> None:
    called = False

    def fetch(*_args) -> dict:
        nonlocal called
        called = True
        return _envelope()

    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=fetch,
    )

    with pytest.raises(ValueError, match="together"):
        runtime.resolve("claim-triage", subject="cust-4711")
    assert called is False


def test_an_empty_tool_list_stays_a_list():
    empty = AgentManifest.model_validate({**MANIFEST, "tools": [], "data_scopes": []})
    assert empty.tools == [] and empty.data_scopes == []
    left_out = {k: v for k, v in MANIFEST.items() if k not in ("tools", "data_scopes")}
    assert empty.sha256() == AgentManifest.model_validate(left_out).sha256()
    # A stored version is read back with the same hash.
    assert AgentManifest.model_validate_json(empty.canonical_json()).sha256() == empty.sha256()
