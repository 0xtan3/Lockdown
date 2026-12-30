"""Abstract interface for Lockdown key providers."""

from __future__ import annotations

from abc import ABC, abstractmethod


class KeyProvider(ABC):
    """Contract implemented by all local and external KMS key backends."""

    name: str
    interactive: bool = False
    is_remote: bool = False

    @abstractmethod
    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        """Retrieve key material for instance_name (optionally creating it on setup)."""

    @abstractmethod
    def store_key(self, instance_name: str, key: bytes) -> None:
        """Persist updated key material (called after key rotation when supported)."""

    @abstractmethod
    def describe(self) -> str:
        """Human-readable non-secret description of this provider."""
