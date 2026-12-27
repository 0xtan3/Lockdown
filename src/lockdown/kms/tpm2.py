"""TPM2 sealed-key provider using Clevis (`clevis-encrypt-tpm2` / `clevis-decrypt-tpm2`)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from lockdown.crypto.keyfile import generate_passphrase, read_keyfile_checked, write_keyfile_atomic
from lockdown.errors import CommandError, CryptoError, KeyProviderError, PrerequisiteError
from lockdown.kms.base import KeyProvider
from lockdown.system import CommandRunner, SubprocessRunner

_PCR_IDS_RE = re.compile(r"^\d+(,\d+)*$")


class Tpm2KeyProvider(KeyProvider):
    """Seals LUKS2 key material to a local TPM2 chip via Clevis (0600 JWE blob on disk)."""

    name = "tpm2"

    def __init__(
        self,
        *,
        blob_path: Path | None = None,
        pcr_bank: str = "sha256",
        pcr_ids: str = "7",
        runner: CommandRunner | None = None,
    ) -> None:
        if pcr_bank not in ("sha1", "sha256", "sha384", "sha512"):
            raise KeyProviderError(f"Unsupported TPM2 PCR bank: '{pcr_bank}'.")
        if not _PCR_IDS_RE.match(pcr_ids):
            raise KeyProviderError(
                f"Invalid TPM2 pcr_ids '{pcr_ids}'. Expected comma-separated integers (e.g. '7' or '0,7')."
            )
        self.blob_path = blob_path
        self.pcr_bank = pcr_bank
        self.pcr_ids = pcr_ids
        self.runner = runner or SubprocessRunner()

    @classmethod
    def from_options(
        cls,
        options: dict[str, Any],
        *,
        runner: CommandRunner | None = None,
    ) -> Tpm2KeyProvider:
        blob_raw = options.get("blob_path")
        blob_path = Path(str(blob_raw)) if blob_raw else None
        return cls(
            blob_path=blob_path,
            pcr_bank=str(options.get("pcr_bank", "sha256")),
            pcr_ids=str(options.get("pcr_ids", "7")),
            runner=runner,
        )

    def _blob_path(self, instance_name: str) -> Path:
        return self.blob_path or Path(f"/etc/lockdown/tpm2/{instance_name}.jwe")

    def _config_json(self) -> str:
        return json.dumps({"pcr_bank": self.pcr_bank, "pcr_ids": self.pcr_ids})

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        blob_path = self._blob_path(instance_name)
        if not blob_path.exists():
            if create:
                generated = generate_passphrase(48).encode("utf-8")
                self.store_key(instance_name, generated)
                return generated
            raise KeyProviderError(f"TPM2 sealed JWE blob not found: {blob_path}")

        try:
            jwe_bytes = read_keyfile_checked(blob_path)
        except CryptoError as exc:
            raise KeyProviderError(str(exc)) from exc

        try:
            res = self.runner.run(
                ["clevis-decrypt-tpm2"],
                input_bytes=jwe_bytes,
                sensitive_input=False,
            )
        except (CommandError, PrerequisiteError) as exc:
            raise KeyProviderError(f"TPM2 unseal failed: {exc}") from exc

        if self.runner.dry_run:
            return b"dry-run-tpm2-key"
        unsealed = res.stdout.encode("utf-8")
        if not unsealed:
            raise KeyProviderError("clevis-decrypt-tpm2 returned empty key material.")
        return unsealed

    def store_key(self, instance_name: str, key: bytes) -> None:
        if not key:
            raise KeyProviderError("Refusing to seal empty key with TPM2.")
        try:
            res = self.runner.run(
                ["clevis-encrypt-tpm2", self._config_json()],
                input_bytes=key,
                sensitive_input=True,
            )
        except (CommandError, PrerequisiteError) as exc:
            raise KeyProviderError(f"TPM2 seal failed: {exc}") from exc

        if self.runner.dry_run:
            return
        jwe_bytes = res.stdout.encode("utf-8")
        if not jwe_bytes.strip():
            raise KeyProviderError("clevis-encrypt-tpm2 returned empty JWE output.")
        try:
            write_keyfile_atomic(self._blob_path(instance_name), jwe_bytes, overwrite=True)
        except CryptoError as exc:
            raise KeyProviderError(str(exc)) from exc

    def describe(self) -> str:
        loc = f", blob={self.blob_path}" if self.blob_path else ""
        return f"tpm2 (pcr_bank={self.pcr_bank}, pcr_ids={self.pcr_ids}{loc})"
