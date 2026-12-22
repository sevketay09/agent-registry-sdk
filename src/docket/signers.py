"""İmza backend'leri: HMAC (varsayılan) ve Cosign.

Arayüz dar tutuldu — `sign(payload) -> str` ve `verify(payload, signature)`.
HMAC simetrik: aynı anahtar imzalar ve doğrular. Cosign asimetrik: özel anahtar
imzalar, açık anahtar doğrular; bu yüzden resolve eden taraf yalnız .pub dosyasına
ihtiyaç duyar ve sızdırılabilecek bir sır taşımaz.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import signing
from .signing import SignerError

COSIGN_PREFIX = "cosign:"
ED25519_PREFIX = "ed25519:"


class Signer(Protocol):
    def sign(self, payload: str) -> str: ...

    def verify(self, payload: str, signature: str) -> None: ...


class HmacSigner:
    """Aktif anahtarla imzalar; doğrulamada anahtar kimliğine göre anahtar seçer.

    `verify_keys` rotasyon sırasında eski imzaların geçerliliğini korur. Anahtar
    kimliği taşımayan eski imzalar için tüm anahtarlar sırayla denenir.
    """

    def __init__(
        self,
        key: str,
        kid: str = "default",
        verify_keys: dict[str, str] | None = None,
    ) -> None:
        if not key:
            raise SignerError("signing key cannot be empty")
        self.key = key
        self.kid = kid
        keys = dict(verify_keys or {})
        keys.setdefault(kid, key)
        self.verify_keys = keys

    def sign(self, payload: str) -> str:
        return signing.sign(payload, self.key, kid=self.kid)

    def verify(self, payload: str, signature: str) -> None:
        kid, _ = signing.parse(signature)
        if kid is not None:
            key = self.verify_keys.get(kid)
            if key is None:
                raise SignerError(f"unknown signing key id: {kid}")
            signing.verify(payload, signature, key)
            return
        for key in self.verify_keys.values():
            try:
                signing.verify(payload, signature, key)
                return
            except signing.SignatureError:
                continue
        raise SignerError("signature does not match any configured key")


class CosignSigner:
    """`cosign sign-blob` / `verify-blob` üzerinden imzalama.

    Özel anahtar yalnız imzalayan tarafta; doğrulayan taraf `pub_key_path` ile
    çalışır ve `key_path` vermek zorunda değildir.
    """

    def __init__(
        self,
        *,
        key_path: str | Path | None = None,
        pub_key_path: str | Path | None = None,
        password: str | None = None,
        binary: str | None = None,
        timeout: int = 60,
    ) -> None:
        self.binary = binary or os.environ.get("COSIGN_BIN") or "cosign"
        if not shutil.which(self.binary) and not Path(self.binary).exists():
            raise SignerError(f"cosign not found: {self.binary}")
        self.key_path = Path(key_path) if key_path else None
        self.pub_key_path = Path(pub_key_path) if pub_key_path else None
        self.password = password or os.environ.get("COSIGN_PASSWORD", "")
        self.timeout = timeout

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        env = {**os.environ, "COSIGN_PASSWORD": self.password}
        return subprocess.run(
            [self.binary, *args],
            capture_output=True,
            text=True,
            timeout=self.timeout,
            env=env,
        )

    def sign(self, payload: str) -> str:
        if not self.key_path:
            raise SignerError("a private key is required to sign")
        with tempfile.TemporaryDirectory() as td:
            blob = Path(td) / "payload.json"
            bundle = Path(td) / "bundle.json"
            blob.write_text(payload, encoding="utf-8")
            # cosign >=2.4 imzayı "bundle" içinde üretir; bundle imza + doğrulama
            # malzemesini (anahtar ipucu, şeffaflık kaydı) birlikte taşır.
            result = self._run(
                [
                    "sign-blob",
                    "--key",
                    str(self.key_path),
                    "--yes",
                    "--bundle",
                    str(bundle),
                    str(blob),
                ]
            )
            if result.returncode != 0:
                raise SignerError(f"cosign sign-blob failed: {result.stderr[:200]}")
            raw = bundle.read_bytes()
        return COSIGN_PREFIX + base64.b64encode(raw).decode("ascii")

    def verify(self, payload: str, signature: str) -> None:
        if not signature.startswith(COSIGN_PREFIX):
            raise SignerError("signature is not in cosign format")
        if not self.pub_key_path:
            raise SignerError("a public key is required to verify")
        try:
            raw = base64.b64decode(signature.removeprefix(COSIGN_PREFIX))
        except Exception as exc:  # noqa: BLE001
            raise SignerError("signature could not be decoded") from exc
        with tempfile.TemporaryDirectory() as td:
            blob = Path(td) / "payload.json"
            bundle = Path(td) / "bundle.json"
            blob.write_text(payload, encoding="utf-8")
            bundle.write_bytes(raw)
            result = self._run(
                ["verify-blob", "--key", str(self.pub_key_path), "--bundle", str(bundle), str(blob)]
            )
        if result.returncode != 0:
            raise SignerError(f"cosign verify-blob failed: {result.stderr[:200]}")


def _load_ed25519_private(path: str | Path) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        raise SignerError(f"ed25519 private key could not be loaded: {path}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SignerError("the private key is not Ed25519")
    return key


def _load_ed25519_public(path: str | Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise SignerError(f"ed25519 public key could not be loaded: {path}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SignerError("the public key is not Ed25519")
    return key


class Ed25519Signer:
    """Asimetrik grant imzası: sunucu özel anahtarı, araçlar yalnız public key'i taşır."""

    def __init__(
        self,
        *,
        private_key_path: str | Path | None = None,
        public_key_path: str | Path | None = None,
        kid: str = "default",
        verify_keys: dict[str, Ed25519PublicKey] | None = None,
    ) -> None:
        self.kid = kid
        self._private = _load_ed25519_private(private_key_path) if private_key_path else None
        self.verify_keys: dict[str, Ed25519PublicKey] = dict(verify_keys or {})
        if public_key_path:
            self.verify_keys.setdefault(kid, _load_ed25519_public(public_key_path))
        if self._private is not None:
            self.verify_keys.setdefault(kid, self._private.public_key())
        if not self.verify_keys:
            raise SignerError("no ed25519 public key configured")

    def sign(self, payload: str) -> str:
        if self._private is None:
            raise SignerError("a private key is required to sign")
        raw = self._private.sign(payload.encode("utf-8"))
        encoded = base64.b64encode(raw).decode("ascii")
        return f"{ED25519_PREFIX}{self.kid}:{encoded}"

    def verify(self, payload: str, signature: str) -> None:
        if not signature.startswith(ED25519_PREFIX):
            raise SignerError("signature is not in ed25519 format")
        rest = signature[len(ED25519_PREFIX) :]
        if ":" in rest:
            kid, encoded = rest.split(":", 1)
        else:
            kid, encoded = self.kid, rest
        key = self.verify_keys.get(kid)
        if key is None:
            raise SignerError(f"unknown signing key id: {kid}")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except Exception as exc:  # noqa: BLE001 - bozuk imza tek tipe indirgenir
            raise SignerError("signature could not be decoded") from exc
        try:
            key.verify(raw, payload.encode("utf-8"))
        except InvalidSignature as exc:
            raise SignerError("signature does not match the payload") from exc


def load_grant_public_keys(settings) -> dict[str, Ed25519PublicKey]:
    """Grant doğrulama anahtarları: public key dosyası, dizin veya özel anahtardan türetilir."""
    keys: dict[str, Ed25519PublicKey] = {}
    if settings.grant_public_key_path:
        keys[settings.grant_signing_key_id] = _load_ed25519_public(settings.grant_public_key_path)
    if settings.grant_public_keys_dir:
        directory = Path(settings.grant_public_keys_dir)
        for path in sorted(directory.glob("*.pub")):
            keys[path.stem] = _load_ed25519_public(path)
    if not keys and settings.grant_signing_key_path:
        private = _load_ed25519_private(settings.grant_signing_key_path)
        keys[settings.grant_signing_key_id] = private.public_key()
    return keys


def get_grant_signer(settings) -> Signer:
    """Grant imzası için backend. Ed25519 yapılandırılmamışsa manifest backend'ine düşer."""
    configured = bool(
        settings.grant_signing_key_path
        or settings.grant_public_key_path
        or settings.grant_public_keys_dir
    )
    if not configured:
        return get_signer(settings)
    keys = load_grant_public_keys(settings)
    if not keys:
        raise SignerError("no grant public keys configured")
    return Ed25519Signer(
        private_key_path=settings.grant_signing_key_path,
        public_key_path=settings.grant_public_key_path,
        kid=settings.grant_signing_key_id,
        verify_keys=keys,
    )


def grant_jwks(settings) -> dict:
    """Grant public key'lerini JWKS (RFC 7517) biçiminde döndürür."""
    keys = []
    for kid, key in sorted(load_grant_public_keys(settings).items()):
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys.append(
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
                "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
            }
        )
    return {"keys": keys}


def get_signer(settings) -> Signer:
    """Ayarlara göre imza backend'i.

    HMAC'te `REGISTRY_SIGNING_KEYS` (kid -> anahtar) rotasyona izin verir;
    tekil `REGISTRY_SIGNING_KEY` aktif kimliğin altına yerleştirilir.
    """
    if settings.signing_backend == "ed25519":
        # The grant key pair signs manifests too, so a client needs one public key set.
        if not settings.grant_signing_key_path:
            raise SignerError("signing_backend=ed25519 needs grant_signing_key_path")
        return get_grant_signer(settings)
    if settings.signing_backend == "cosign":
        return CosignSigner(
            key_path=settings.cosign_key_path,
            pub_key_path=settings.cosign_pub_key_path,
            password=settings.cosign_password,
        )
    active = settings.registry_signing_key_id
    keys = dict(settings.registry_signing_keys or {})
    if settings.registry_signing_key:
        keys.setdefault(active, settings.registry_signing_key)
    if not keys:
        raise SignerError("no signing key configured")
    if active not in keys:
        raise SignerError(f"active signing key id is not configured: {active}")
    return HmacSigner(keys[active], kid=active, verify_keys=keys)
