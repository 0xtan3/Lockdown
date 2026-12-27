"""Key provider registry and documented extension stubs for external KMS/TPM2."""

from __future__ import annotations

from pathlib import Path

from lockdown.config import KmsConfig
from lockdown.errors import KeyProviderError
from lockdown.kms.base import KeyProvider
from lockdown.kms.local import KeyfileKeyProvider, PromptKeyProvider

_STUB_INSTALL_HINTS: dict[str, tuple[str, str]] = {
    "vault": ("HashiCorp Vault", "pip install 'lockdown[vault]'"),
    "aws-kms": ("AWS KMS", "pip install 'lockdown[aws]'"),
    "gcp-kms": ("Google Cloud KMS", "pip install 'lockdown[gcp]'"),
    "azure-kv": ("Azure Key Vault", "pip install 'lockdown[azure]'"),
    "tpm2": ("TPM2 / systemd-cryptenroll / Clevis", "install tpm2-tools and clevis-tpm2"),
}


class PlannedExternalKeyProvider(KeyProvider):
    """Explicit placeholder for external KMS/TPM2 backends until configured/implemented."""

    def __init__(self, provider_name: str, options: dict[str, object] | None = None) -> None:
        self.name = provider_name
        self.options = options or {}

    def _raise(self) -> None:
        label, hint = _STUB_INSTALL_HINTS.get(self.name, (self.name, "see Lockdown docs"))
        raise KeyProviderError(
            f"KMS provider '{self.name}' ({label}) is a planned plugin stub in v2.0. "
            f"Use 'prompt' or 'keyfile' today, or implement the adapter after: {hint}."
        )

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        self._raise()
        raise AssertionError("unreachable")

    def store_key(self, instance_name: str, key: bytes) -> None:
        self._raise()

    def describe(self) -> str:
        label, _hint = _STUB_INSTALL_HINTS.get(self.name, (self.name, ""))
        return f"{self.name} ({label} — plugin stub)"


def list_providers() -> list[str]:
    """Return all known KMS provider identifiers."""
    return ["prompt", "keyfile", *_STUB_INSTALL_HINTS.keys()]


def build_key_provider(cfg: KmsConfig) -> KeyProvider:
    """Instantiate the configured KeyProvider."""
    if cfg.provider == "prompt":
        return PromptKeyProvider()
    if cfg.provider == "keyfile":
        if not cfg.keyfile_path:
            raise KeyProviderError("keyfile_path is required when kms.provider is 'keyfile'.")
        enforce = bool(cfg.options.get("enforce_permissions", True))
        return KeyfileKeyProvider(Path(cfg.keyfile_path), enforce_permissions=enforce)
    if cfg.provider in _STUB_INSTALL_HINTS:
        return PlannedExternalKeyProvider(cfg.provider, cfg.options)
    raise KeyProviderError(f"Unsupported KMS provider: '{cfg.provider}'.")
