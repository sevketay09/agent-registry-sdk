"""input_schema and limits: optional, validated, and hashed like the TypeScript client does."""

from __future__ import annotations

from typing import Any

import pytest
from test_sdk import MANIFEST

from docket import AgentManifest

SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["ticket"],
    "additionalProperties": False,
    "properties": {
        "ticket": {"type": "string", "pattern": "^T-[0-9]+$", "description": "bilet numarası"},
        "amount": {"type": "number", "exclusiveMinimum": 0},
        "tags": {"type": "array", "items": {"$ref": "#/$defs/tag"}, "maxItems": 5},
    },
    "$defs": {"tag": {"enum": ["a", "b", None]}},
}
LIMITS = {"max_seconds": 120, "max_steps": 10}


def _manifest(**extra: Any) -> AgentManifest:
    return AgentManifest.model_validate({**MANIFEST, **extra})


def test_absent_fields_are_invisible() -> None:
    plain = _manifest()
    assert "input_schema" not in plain.canonical_json()
    assert "limits" not in plain.canonical_json()
    assert _manifest(input_schema=None, limits=None).sha256() == plain.sha256()


def test_existing_manifests_keep_their_hash() -> None:
    assert _manifest().sha256() == (
        "sha256:29133af36d4a5891ba304b969a6bc33674ecfc19d078dc8cb7f696eb2040cdd4"
    )


def test_the_fields_are_part_of_the_hash() -> None:
    manifest = _manifest(input_schema=SCHEMA, limits=LIMITS)
    assert '"limits":{"max_seconds":120,"max_steps":10}' in manifest.canonical_json()
    # Shared with the TypeScript verifier: same manifest, same hash.
    assert manifest.sha256() == (
        "sha256:bdf05c2c31c7de249834d337f8f7cd29fe4e8cbae732a66677e46ae9c2ef8684"
    )


def test_one_limit_alone_is_enough() -> None:
    assert '"limits":{"max_steps":3}' in _manifest(limits={"max_steps": 3}).canonical_json()


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"max_seconds": 0},
        {"max_seconds": 86401},
        {"max_steps": 201},
        {"max_steps": -1},
        {"max_steps": True},
        {"max_steps": "5"},
        {"max_seconds": 1.5},
        {"max_tokens": 5},
    ],
)
def test_bad_limits_are_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="limits"):
        _manifest(limits=bad)


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "strin"},
        {"required": "ticket"},
        {"properties": {"a": {"$ref": "https://example.invalid/schema.json"}}},
        {"$dynamicRef": "other.json#a"},
        # exclude_none would drop these keys from the canonical JSON and change the schema.
        {"const": None},
        {"anyOf": [{"default": None}]},
        {"maximum": float("nan")},
        {"description": "x" * 70_000},
        "object",
    ],
)
def test_bad_input_schema_is_refused(bad: Any) -> None:
    with pytest.raises(ValueError, match="input_schema"):
        _manifest(input_schema=bad)


def test_a_schema_too_deep_to_check_is_refused() -> None:
    schema: dict[str, Any] = {}
    for _ in range(3000):
        schema = {"not": schema}
    with pytest.raises(ValueError, match="input_schema"):
        _manifest(input_schema=schema)
