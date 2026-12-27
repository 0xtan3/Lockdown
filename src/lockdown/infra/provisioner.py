"""End-to-end idempotent provisioning and rollback-safe database migration."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from lockdown.config import InstanceConfig
from lockdown.crypto.luks import LuksManager
from lockdown.engines.base import DatabaseEngine
from lockdown.engines.registry import get_engine
from lockdown.errors import MigrationError, PrerequisiteError
from lockdown.infra.systemd import install_systemd_units
from lockdown.kms.base import KeyProvider
from lockdown.system import (
    CommandRunner,
    directory_stats,
    fs_free_bytes,
    require_root,
    resolve_uid_gid,
)


@dataclass(frozen=True)
class SetupReport:
    """Summary returned after successfully provisioning an encrypted instance."""

    instance_name: str
    engine: str
    mapper_name: str
    mount_point: str
    data_dir: str
    header_backup_path: str | None
    migrated_from: str | None
    original_backup_path: str | None
    systemd_unit: str | None
    healthy: bool
    health_detail: str


class Provisioner:
    """Orchestrates LUKS2 setup, data migration, DB configuration, and systemd units."""

    def __init__(
        self,
        runner: CommandRunner,
        *,
        luks: LuksManager | None = None,
        os_family: str | None = None,
        unit_dir: Path = Path("/etc/systemd/system"),
    ) -> None:
        self.runner = runner
        self.luks = luks or LuksManager(runner)
        self.os_family = os_family
        self.unit_dir = unit_dir

    def _preflight_disk_space(self, instance: InstanceConfig) -> None:
        if self.runner.dry_run or instance.volume.mode != "loop" or instance.volume.sparse:
            return
        assert instance.volume.image_path is not None
        img = Path(instance.volume.image_path)
        if img.exists():
            return
        needed = instance.volume.size_bytes()
        available = fs_free_bytes(img.parent)
        if available < needed:
            raise PrerequisiteError(
                f"Insufficient disk space for {img}: need {needed} bytes, "
                f"only {available} bytes available."
            )

    def _ensure_data_dir_ownership(
        self,
        data_dir: Path,
        engine: DatabaseEngine,
    ) -> None:
        if self.runner.dry_run:
            return
        data_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(data_dir, engine.data_dir_mode)
        user, group = engine.user_group()
        if user or group:
            uid, gid = resolve_uid_gid(user, group)
            os.chown(
                data_dir,
                uid if uid is not None else -1,
                gid if gid is not None else -1,
            )

    def _migrate_data(
        self,
        source_dir: Path,
        target_dir: Path,
    ) -> tuple[int, int]:
        """Copy existing DB files using rsync -aHAX and verify file count/byte parity."""
        self.runner.run(["rsync", "-aHAX", f"{source_dir}/", f"{target_dir}/"])
        if self.runner.dry_run:
            return (0, 0)
        src_count, src_bytes = directory_stats(source_dir)
        dst_count, dst_bytes = directory_stats(target_dir)
        if src_count != dst_count or src_bytes != dst_bytes:
            raise MigrationError(
                f"Data migration verification failed: source has {src_count} files "
                f"({src_bytes} bytes), destination has {dst_count} files ({dst_bytes} bytes)."
            )
        return src_count, src_bytes

    def setup(
        self,
        instance: InstanceConfig,
        key_provider: KeyProvider,
        *,
        config_path: Path,
        engine: DatabaseEngine | None = None,
        volume_only: bool = False,
    ) -> SetupReport:
        """Provision a complete encrypted database instance (or only the LUKS2 volume)."""
        require_root(dry_run=self.runner.dry_run, action=f"Setting up '{instance.name}'")
        adapter = engine or get_engine(instance.service, os_family=self.os_family)
        self._preflight_disk_space(instance)

        # 1. Optionally install database packages (skipped in volume-only / Docker mode).
        if not volume_only and instance.service.install_packages:
            adapter.install(self.runner)

        # 2. Obtain or generate encryption key.
        key_bytes = key_provider.get_key(instance.name, create=True)

        # 3. Prepare backing storage, format LUKS2 (only if not already formatted), backup header.
        volume = instance.volume
        mapper_name = instance.mapper_name
        mount_point = Path(volume.mount_point)

        if volume.mode == "loop":
            assert volume.image_path is not None and volume.size is not None
            self.luks.create_image(Path(volume.image_path), volume.size, sparse=volume.sparse)

        target_dev, _loop_dev = self.luks.resolve_backing_device(volume, attach=True)
        already_luks = (not self.runner.dry_run) and self.luks.is_luks(target_dev)
        header_backup_path: Path | None = None

        if not already_luks:
            self.luks.format_volume(target_dev, volume, key_bytes)
            header_backup_path = self.luks.backup_header(volume, mapper_name)

        mapper_path = self.luks.open_volume(target_dev, mapper_name, key_bytes)
        if not already_luks:
            self.luks.format_filesystem(mapper_path, volume.filesystem, mapper_name)
        self.luks.mount(mapper_path, mount_point, options=volume.mount_options)

        # 4. Create engine-specific data directory (skip host chown/user lookup in volume-only mode).
        data_dir = adapter.data_dir_on_mount(mount_point)
        if volume_only:
            if not self.runner.dry_run:
                data_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(data_dir, adapter.data_dir_mode)
                if adapter.engine_name == "supabase":
                    (data_dir / "db" / "data").mkdir(parents=True, exist_ok=True)
                    (data_dir / "storage").mkdir(parents=True, exist_ok=True)

            systemd_unit_name: str | None = None
            if instance.enable_systemd:
                units = install_systemd_units(
                    instance,
                    config_path=config_path,
                    service_unit=None,
                    runner=self.runner,
                    unit_dir=self.unit_dir,
                    enable=True,
                )
                systemd_unit_name = units.mount_unit_name

            return SetupReport(
                instance_name=instance.name,
                engine=adapter.engine_name,
                mapper_name=mapper_name,
                mount_point=volume.mount_point,
                data_dir=str(data_dir),
                header_backup_path=str(header_backup_path) if header_backup_path else None,
                migrated_from=None,
                original_backup_path=None,
                systemd_unit=systemd_unit_name,
                healthy=True,
                health_detail="volume-only (skipped host service setup)",
            )

        self._ensure_data_dir_ownership(data_dir, adapter)

        # 5. Stop service if running, migrate existing data (if present), reconfigure, and verify.
        src_dir = adapter.source_data_dir()
        should_migrate = (
            src_dir is not None
            and src_dir != data_dir
            and (src_dir.is_dir() and any(src_dir.iterdir()))
        )
        was_running = adapter.has_managed_service() and adapter.is_running(self.runner)
        orig_backup_path: Path | None = None
        config_backup_path: Path | None = None
        cfg_target = adapter.config_path()

        try:
            if was_running:
                adapter.stop(self.runner)

            if should_migrate and src_dir is not None:
                self._migrate_data(src_dir, data_dir)
                stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
                orig_backup_path = src_dir.with_name(f"{src_dir.name}.lockdown-backup-{stamp}")
                if not self.runner.dry_run:
                    shutil.move(str(src_dir), str(orig_backup_path))

            config_backup_path = adapter.configure_data_dir(data_dir, self.runner)

            systemd_unit_name: str | None = None
            if instance.enable_systemd:
                units = install_systemd_units(
                    instance,
                    config_path=config_path,
                    service_unit=adapter.service_name(),
                    runner=self.runner,
                    unit_dir=self.unit_dir,
                    enable=True,
                )
                systemd_unit_name = units.mount_unit_name

            if adapter.has_managed_service():
                adapter.start(self.runner)
            healthy, health_detail = adapter.health_check(self.runner)
            if not healthy:
                raise MigrationError(
                    f"Health check failed for '{instance.name}' after setup: {health_detail}"
                )
        except Exception as exc:
            # Roll back config and original data directory so the host stays usable.
            adapter.restore_config(config_backup_path, cfg_target, self.runner)
            if orig_backup_path is not None and src_dir is not None and not self.runner.dry_run:
                if orig_backup_path.exists() and not src_dir.exists():
                    shutil.move(str(orig_backup_path), str(src_dir))
            if was_running:
                try:
                    adapter.start(self.runner)
                except Exception:
                    pass
            if isinstance(exc, MigrationError):
                raise
            raise MigrationError(
                f"Setup failed for '{instance.name}'; rolled back configuration/data directory: {exc}"
            ) from exc

        return SetupReport(
            instance_name=instance.name,
            engine=adapter.engine_name,
            mapper_name=mapper_name,
            mount_point=volume.mount_point,
            data_dir=str(data_dir),
            header_backup_path=str(header_backup_path) if header_backup_path else None,
            migrated_from=str(src_dir) if should_migrate and src_dir else None,
            original_backup_path=str(orig_backup_path) if orig_backup_path else None,
            systemd_unit=systemd_unit_name,
            healthy=healthy,
            health_detail=health_detail,
        )
