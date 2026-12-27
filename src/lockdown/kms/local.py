"""Built-in local key providers (prompted passphrase and strict 0600 keyfile)."""

from __future__ import annotations

import getpass
from pathlib import Path

from lockdown.crypto.keyfile import (
    generate_passphrase,
    read_keyfile_checked,
    write_keyfile_atomic,
)
from lockdown.errors import CryptoError, KeyProviderError
from lockdown.kms.base import KeyProvider


class PromptKeyProvider(KeyProvider):
    """Interactive passphrase provider — never writes keys to disk."""

    name = "prompt"
    interactive = True

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        try:
            prompt = f"Enter passphrase for '{instance_name}': "
            first = getpass.getpass(prompt)
            if not first:
                raise KeyProviderError("Passphrase cannot be empty.")
            if create:
                second = getpass.getpass(f"Confirm passphrase for '{instance_name}': ")
                if first != second:
                    raise KeyProviderError("Passphrases do not match.")
        except (EOFError, KeyboardInterrupt) as exc:
            raise KeyProviderError("Passphrase entry cancelled.") from exc
        return first.encode("utf-8")

    def store_key(self, instance_name: str, key: bytes) -> None:
        # Prompt provider never persists keys on disk.
        return None

    def describe(self) -> str:
        return "interactive prompt (in-memory only)"


class KeyfileKeyProvider(KeyProvider):
    """File-backed key provider enforcing atomic writes and 0600 permissions."""

    name = "keyfile"

    def __init__(self, keyfile_path: Path, *, enforce_permissions: bool = True) -> None:
        self.keyfile_path = keyfile_path
        self.enforce_permissions = enforce_permissions

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        if create and not self.keyfile_path.exists():
            generated = generate_passphrase(48).encode("utf-8")
            try:
                write_keyfile_atomic(self.keyfile_path, generated, overwrite=False)
            except CryptoError as exc:
                raise KeyProviderError(str(exc)) from exc
            return generated
        try:
            return read_keyfile_checked(
                self.keyfile_path, enforce_permissions=self.enforce_permissions
            )
        except CryptoError as exc:
            raise KeyProviderError(str(exc)) from exc

    def store_key(self, instance_name: str, key: bytes) -> None:
        try:
            write_keyfile_atomic(self.keyfile_path, key, overwrite=True)
        except CryptoError as exc:
            raise KeyProviderError(str(exc)) from exc

    def describe(self) -> str:
        return f"keyfile ({self.keyfile_path}, mode 0600)"
