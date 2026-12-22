"""package_digest: format, compatibility with content_digest, canonical hash."""

from __future__ import annotations

import pytest
from test_sdk import MANIFEST

from docket import AgentManifest

DIGEST = "sha256:" + "a" * 64


def _manifest(**extra: str | None) -> AgentManifest:
    return AgentManifest.model_validate({**MANIFEST, **extra})


def test_absent_digest_is_invisible() -> None:
    assert "package_digest" not in _manifest().canonical_json()
    assert _manifest(package_digest=None).sha256() == _manifest().sha256()
    assert _manifest().effective_package_digest is None


def test_package_digest_is_part_of_the_hash() -> None:
    manifest = _manifest(package_digest=DIGEST)
    assert f'"package_digest":"{DIGEST}"' in manifest.canonical_json()
    # Shared with the TypeScript verifier: same manifest, same hash.
    assert manifest.sha256() == (
        "sha256:b76664e29a5ab5ee32db9d5fce707bbb511b4aeb533d4a9b335d7e8c9fcd86ed"
    )


@pytest.mark.parametrize(
    "bad",
    ["foo", "a" * 64, "sha256:" + "a" * 63, "sha256:" + "A" * 64, DIGEST + "\n"],
)
def test_malformed_package_digest_is_rejected(bad: str) -> None:
    with pytest.raises(ValueError, match="package_digest"):
        _manifest(package_digest=bad)


def test_stored_content_digest_keeps_its_canonical_form() -> None:
    manifest = _manifest(content_digest="legacy-value")
    assert '"content_digest":"legacy-value"' in manifest.canonical_json()
    assert manifest.effective_package_digest == "legacy-value"


def test_both_digests_must_be_equal() -> None:
    both = _manifest(package_digest=DIGEST, content_digest=DIGEST)
    assert both.effective_package_digest == DIGEST
    with pytest.raises(ValueError, match="differs"):
        _manifest(package_digest=DIGEST, content_digest="sha256:" + "b" * 64)
