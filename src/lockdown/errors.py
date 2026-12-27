"""Typed exception hierarchy for Lockdown."""

from __future__ import annotations

from collections.abc import Sequence


class LockdownError(Exception):
    """Base error for all expected Lockdown failures."""

    exit_code: int = 1


class ConfigError(LockdownError):
    """Configuration loading or validation failed."""

    exit_code = 2


class PrerequisiteError(LockdownError):
    """Required system tool, kernel module, or privilege is missing."""

    exit_code = 3


class CommandError(LockdownError):
    """An external system command failed."""

    exit_code = 4

    def __init__(
        self,
        command: Sequence[str],
        returncode: int,
        stderr: str = "",
        stdout: str = "",
        message: str | None = None,
    ) -> None:
        self.command = list(command)
        self.returncode = returncode
        self.stderr = stderr.strip()
        self.stdout = stdout.strip()
        cmd_str = " ".join(self.command)
        if message:
            detail = message
        else:
            detail = f"Command failed (exit {returncode}): {cmd_str}"
            if self.stderr:
                detail = f"{detail}\n{self.stderr}"
        super().__init__(detail)


class CryptoError(LockdownError):
    """Cryptographic operation, key handling, or LUKS2 lifecycle error."""

    exit_code = 5


class KeyProviderError(LockdownError):
    """Key provider resolution, storage, or plugin configuration error."""

    exit_code = 6


class EngineError(LockdownError):
    """Database engine setup, configuration, health check, or dump/restore error."""

    exit_code = 7


class MigrationError(LockdownError):
    """Data migration failed (rollback may have been executed)."""

    exit_code = 8


class BackupError(LockdownError):
    """Backup creation, encryption, transfer, or restore error."""

    exit_code = 9
