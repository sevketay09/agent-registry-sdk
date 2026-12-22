"""resolve(version=): pinned release, no offline cache, registry status on refusal."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from test_sdk import MANIFEST

from docket import AgentManifest, AgentRuntime, HmacSigner, ResolutionError, build_signed_payload

KEY = "version-test-key"


def _payload(version: str) -> dict:
    manifest = AgentManifest.model_validate({**MANIFEST, "version": version})
    expires = (datetime.now(UTC) + timedelta(seconds=300)).isoformat()
    fields = {
        "agent": manifest.agent,
        "tenant": manifest.tenant,
        "version": version,
        "env": "prod",
        "region": "default",
        "manifest_hash": manifest.sha256(),
        "expires_at": expires,
    }
    return {
        **fields,
        "manifest": manifest.model_dump(mode="json", exclude_none=True),
        "signature": HmacSigner(KEY).sign(build_signed_payload(**fields)),
    }


def _runtime(tmp_path: Path, **kwargs: object) -> AgentRuntime:
    params: dict = {
        "base_url": "http://registry.invalid",
        "api_key": "k",
        "signing_key": KEY,
        "tenant": MANIFEST["tenant"],
        "cache_dir": tmp_path,
    }
    return AgentRuntime(**{**params, **kwargs})


def test_version_is_sent_and_the_cache_is_left_alone(tmp_path: Path) -> None:
    urls: list[str] = []

    def fetch(url: str, _key: str, _timeout: float) -> dict:
        urls.append(url)
        return _payload("2.0.0")

    agent = _runtime(tmp_path, fetch=fetch).resolve("claim-triage", version="2.0.0")

    assert agent.version == "2.0.0"
    assert urls[0].endswith("&version=2.0.0")
    assert list(tmp_path.iterdir()) == []


def test_another_version_than_asked_is_rejected(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path, fetch=lambda *_: _payload("3.0.0"))

    with pytest.raises(ResolutionError, match="asked for version 2.0.0"):
        runtime.resolve("claim-triage", version="2.0.0")


def test_a_refusal_is_not_hidden_behind_the_cache_and_keeps_its_status(tmp_path: Path) -> None:
    class Refuse(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({"error": {"code": "version_retired"}}).encode()
            self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Refuse)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        _runtime(tmp_path, fetch=lambda *_: _payload("2.0.0")).resolve("claim-triage")
        runtime = _runtime(tmp_path, base_url=f"http://127.0.0.1:{server.server_address[1]}")

        with pytest.raises(ResolutionError) as refused:
            runtime.resolve("claim-triage", version="2.0.0")
    finally:
        server.shutdown()
        server.server_close()

    assert refused.value.status == 403
