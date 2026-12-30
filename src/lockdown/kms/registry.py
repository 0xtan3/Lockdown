"""Key provider registry."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import time

from lockdown.config import KmsConfig
from lockdown.errors import KeyProviderError
from lockdown.kms.aws import AwsKmsKeyProvider
from lockdown.kms.base import KeyProvider
from lockdown.kms.local import KeyfileKeyProvider, PromptKeyProvider
from lockdown.kms.tpm2 import Tpm2KeyProvider
from lockdown.kms.vault import VaultKeyProvider
from lockdown.system import CommandRunner

REMOTE_KMS_PROVIDERS = frozenset({"vault", "aws-kms", "gcp-kms", "azure-kv"})

_UNIMPLEMENTED: dict[str, tuple[str, str]] = {
    "gcp-kms": ("Google Cloud KMS", "pip install 'lockdownctl[gcp]'"),
    "azure-kv": ("Azure Key Vault", "pip install 'lockdownctl[azure]'"),
}


class StubKeyProvider(KeyProvider):
    is_remote = True

    def __init__(self, provider_name: str) -> None:
        self.name = provider_name

    def _raise(self) -> None:
        label, hint = _UNIMPLEMENTED[self.name]
        raise KeyProviderError(
            f"KMS provider '{self.name}' ({label}) is a stub not yet implemented. "
            f"Use 'prompt', 'keyfile', 'vault', 'aws-kms', or 'tpm2' instead, "
            f"or add the adapter after: {hint}."
        )

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        self._raise()
        raise AssertionError("unreachable")

    def store_key(self, instance_name: str, key: bytes) -> None:
        self._raise()

    def describe(self) -> str:
        label, _ = _UNIMPLEMENTED[self.name]
        return f"{self.name} ({label}, stub)"


def list_providers() -> list[str]:
    return ["prompt", "keyfile", "vault", "aws-kms", "tpm2", *_UNIMPLEMENTED.keys()]


def build_key_provider(cfg: KmsConfig, *, runner: CommandRunner | None = None) -> KeyProvider:
    if cfg.provider == "prompt":
        return PromptKeyProvider()
    if cfg.provider == "keyfile":
        if not cfg.keyfile_path:
            raise KeyProviderError("keyfile_path is required when kms.provider is 'keyfile'.")
        enforce = bool(cfg.options.get("enforce_permissions", True))
        return KeyfileKeyProvider(Path(cfg.keyfile_path), enforce_permissions=enforce)
    if cfg.provider == "vault":
        return VaultKeyProvider.from_options(cfg.options)
    if cfg.provider == "aws-kms":
        return AwsKmsKeyProvider.from_options(cfg.options)
    if cfg.provider == "tpm2":
        return Tpm2KeyProvider.from_options(cfg.options, runner=runner)
    if cfg.provider in _UNIMPLEMENTED:
        return StubKeyProvider(cfg.provider)
    raise KeyProviderError(f"Unsupported KMS provider: '{cfg.provider}'.")


def fetch_key_with_retry(
    provider: KeyProvider,
    instance_name: str,
    *,
    create: bool = False,
    retries: int = 1,
    retry_delay: float = 5.0,
    max_delay: float = 30.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    on_retry: Callable[[int, int, float, KeyProviderError], None] | None = None,
) -> bytes:
    """Fetch key material, retrying with exponential backoff only for remote KMS backends."""
    if retries < 1:
        raise ValueError("retries must be at least 1.")
    if retry_delay < 0:
        raise ValueError("retry_delay cannot be negative.")

    max_attempts = retries if provider.is_remote else 1
    for attempt in range(1, max_attempts + 1):
        try:
            return provider.get_key(instance_name, create=create)
        except KeyProviderError as exc:
            if attempt >= max_attempts:
                raise
            delay = min(max_delay, retry_delay * (2 ** (attempt - 1)))
            if on_retry is not None:
                on_retry(attempt, max_attempts, delay, exc)
            if delay > 0:
                sleep_fn(delay)
    raise AssertionError("unreachable")
