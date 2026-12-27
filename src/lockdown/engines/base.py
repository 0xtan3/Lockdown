"""Abstract contract shared by all Lockdown database/service adapters."""

from __future__ import annotations

import os
import shutil
import tarfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from lockdown.config import ServiceConfig
from lockdown.errors import EngineError
from lockdown.system import CommandRunner


def safe_extract_tar_gz(archive_path: Path, dest_dir: Path, *, label: str = "backup") -> None:
    """Extract a .tar.gz archive after rejecting any member escaping dest_dir."""
    root = dest_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, mode="r:gz") as tar:
        for member in tar.getmembers():
            target = (dest_dir / member.name).resolve()
            if target != root and not str(target).startswith(str(root) + os.sep):
                raise EngineError(f"Unsafe path in {label} archive: {member.name}")
        tar.extractall(dest_dir, filter="data")


@dataclass(frozen=True)
class DumpResult:
    """Outcome of a logical or consistent filesystem dump."""

    path: Path
    format_name: str
    engine: str


class DatabaseEngine(ABC):
    """Adapter encapsulating install, lifecycle, config, health, and backup per engine."""

    engine_name: str
    default_data_subdir: str = "data"
    default_data_dir_mode: int = 0o750

    def __init__(self, config: ServiceConfig, os_family: str = "debian") -> None:
        self.config = config
        self.os_family = os_family

    @property
    def data_subdir(self) -> str:
        return self.config.data_subdir or self.default_data_subdir

    @property
    def data_dir_mode(self) -> int:
        raw_mode = self.config.options.get("data_dir_mode")
        if raw_mode is not None:
            return int(str(raw_mode), 8) if isinstance(raw_mode, str) else int(raw_mode)
        return self.default_data_dir_mode

    @abstractmethod
    def service_name(self) -> str | None:
        """Systemd service unit name (without requiring .service suffix)."""

    def has_managed_service(self) -> bool:
        """Return True if this engine manages a start/stop lifecycle (systemd or Compose)."""
        return bool(self.service_name())

    @abstractmethod
    def user_group(self) -> tuple[str | None, str | None]:
        """Default (user, group) owning the service's encrypted data directory."""

    @abstractmethod
    def source_data_dir(self) -> Path | None:
        """Existing data directory to migrate from (None if fresh/unspecified)."""

    @abstractmethod
    def config_path(self) -> Path | None:
        """Primary config or drop-in file path modified to point to encrypted storage."""

    @abstractmethod
    def default_port(self) -> int | None:
        """Default TCP port for health checks and compose export."""

    @abstractmethod
    def container_data_dir(self) -> str:
        """In-container data path used by `export-compose`."""

    def data_dir_on_mount(self, mount_point: Path) -> Path:
        # Keep DB files in a subdir so ext4 lost+found never interferes with initdb.
        return mount_point / self.data_subdir

    def prepare_data_dir(self, data_dir: Path) -> None:
        """Create any engine-specific subdirectories inside data_dir."""
        data_dir.mkdir(parents=True, exist_ok=True)

    @abstractmethod
    def install(self, runner: CommandRunner) -> None:
        """Install engine packages using the host OS package manager."""

    def stop(self, runner: CommandRunner) -> None:
        unit = self.service_name()
        if unit:
            runner.run(["systemctl", "stop", unit])

    def start(self, runner: CommandRunner) -> None:
        unit = self.service_name()
        if unit:
            runner.run(["systemctl", "start", unit])

    def is_running(self, runner: CommandRunner) -> bool:
        unit = self.service_name()
        if not unit:
            return False
        res = runner.run(["systemctl", "is-active", unit], check=False)
        return res.returncode == 0 and res.stdout.strip() == "active"

    @abstractmethod
    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        """Return (is_healthy, human_readable_detail)."""

    @abstractmethod
    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        """Point the service at new_data_dir; return backup path if a file was modified."""

    def restore_config(self, backup_path: Path | None, target_path: Path | None, runner: CommandRunner) -> None:
        """Restore config file modified by configure_data_dir during rollback."""
        if runner.dry_run or target_path is None:
            return
        if backup_path is not None and backup_path.is_file():
            shutil.copy2(backup_path, target_path)
        elif backup_path is None and target_path.is_file():
            target_path.unlink(missing_ok=True)

    @abstractmethod
    def dump(self, output_path: Path, data_dir: Path, runner: CommandRunner) -> DumpResult:
        """Produce a consistent dump at output_path."""

    @abstractmethod
    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        """Restore dump_path into the active service/data_dir."""

    def _backup_existing_file(self, path: Path, runner: CommandRunner) -> Path | None:
        if runner.dry_run or not path.is_file():
            return None
        backup = path.with_name(f"{path.name}.lockdown-orig")
        if not backup.exists():
            shutil.copy2(path, backup)
        return backup
