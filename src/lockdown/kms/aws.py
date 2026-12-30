"""AWS KMS envelope key provider (stores only KMS-encrypted ciphertext on disk)."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from lockdown.crypto.keyfile import generate_passphrase, read_keyfile_checked, write_keyfile_atomic
from lockdown.errors import CryptoError, KeyProviderError
from lockdown.kms.base import KeyProvider


def _default_boto3_client(region: str | None) -> Any:
    try:
        import boto3  # type: ignore[import-not-found]
    except ImportError as exc:
        raise KeyProviderError(
            "AWS KMS provider requires boto3. Install it with: pip install 'lockdownctl[aws]'."
        ) from exc
    return boto3.client("kms", region_name=region) if region else boto3.client("kms")


class AwsKmsKeyProvider(KeyProvider):
    """Envelope-encrypts LUKS2 keys with an AWS KMS CMK (IAM role / instance profile auth)."""

    name = "aws-kms"
    is_remote = True

    def __init__(
        self,
        *,
        key_id: str,
        ciphertext_path: Path | None = None,
        region: str | None = None,
        encryption_context: dict[str, str] | None = None,
        kms_client: Any = None,
    ) -> None:
        if not key_id.strip():
            raise KeyProviderError("AWS KMS provider requires kms.options.key_id (ARN or alias).")
        self.key_id = key_id.strip()
        self.ciphertext_path = ciphertext_path
        self.region = region
        self.encryption_context = encryption_context or {}
        self._client = kms_client

    @classmethod
    def from_options(cls, options: dict[str, Any]) -> AwsKmsKeyProvider:
        key_id = str(options.get("key_id") or "").strip()
        if not key_id:
            raise KeyProviderError("AWS KMS provider requires kms.options.key_id (ARN or alias).")
        ct_raw = options.get("ciphertext_path")
        ct_path = Path(str(ct_raw)) if ct_raw else None
        region = str(options["region"]) if options.get("region") else None
        enc_ctx_raw = options.get("encryption_context")
        enc_ctx = (
            {str(k): str(v) for k, v in enc_ctx_raw.items()}
            if isinstance(enc_ctx_raw, dict)
            else {}
        )
        return cls(
            key_id=key_id,
            ciphertext_path=ct_path,
            region=region,
            encryption_context=enc_ctx,
        )

    def _get_client(self) -> Any:
        if self._client is None:
            self._client = _default_boto3_client(self.region)
        return self._client

    def _blob_path(self, instance_name: str) -> Path:
        return self.ciphertext_path or Path(f"/etc/lockdown/kms/{instance_name}.kms.b64")

    def _context(self, instance_name: str) -> dict[str, str]:
        ctx = {"lockdown_instance": instance_name}
        ctx.update(self.encryption_context)
        return ctx

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        blob_path = self._blob_path(instance_name)
        if not blob_path.exists():
            if create:
                generated = generate_passphrase(48).encode("utf-8")
                self.store_key(instance_name, generated)
                return generated
            raise KeyProviderError(f"AWS KMS ciphertext blob not found: {blob_path}")

        try:
            encoded = read_keyfile_checked(blob_path).strip()
            ciphertext_blob = base64.b64decode(encoded, validate=True)
        except (CryptoError, ValueError) as exc:
            raise KeyProviderError(f"Invalid AWS KMS ciphertext blob {blob_path}: {exc}") from exc

        try:
            resp = self._get_client().decrypt(
                CiphertextBlob=ciphertext_blob,
                KeyId=self.key_id,
                EncryptionContext=self._context(instance_name),
            )
        except Exception as exc:
            raise KeyProviderError(f"AWS KMS decrypt failed for '{instance_name}': {exc}") from exc

        plaintext = resp.get("Plaintext")
        if not isinstance(plaintext, (bytes, bytearray)) or not plaintext:
            raise KeyProviderError("AWS KMS decrypt returned empty plaintext.")
        return bytes(plaintext)

    def store_key(self, instance_name: str, key: bytes) -> None:
        if not key:
            raise KeyProviderError("Refusing to encrypt empty key with AWS KMS.")
        try:
            resp = self._get_client().encrypt(
                KeyId=self.key_id,
                Plaintext=key,
                EncryptionContext=self._context(instance_name),
            )
        except Exception as exc:
            raise KeyProviderError(f"AWS KMS encrypt failed for '{instance_name}': {exc}") from exc

        ct = resp.get("CiphertextBlob")
        if not isinstance(ct, (bytes, bytearray)) or not ct:
            raise KeyProviderError("AWS KMS encrypt returned empty ciphertext.")
        blob_path = self._blob_path(instance_name)
        try:
            write_keyfile_atomic(blob_path, base64.b64encode(bytes(ct)), overwrite=True)
        except CryptoError as exc:
            raise KeyProviderError(str(exc)) from exc

    def describe(self) -> str:
        loc = f", blob={self.ciphertext_path}" if self.ciphertext_path else ""
        return f"aws-kms ({self.key_id}{loc})"
