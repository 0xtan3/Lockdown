"""Tests for Deployer orchestration, migration parity, rollback, and systemd templates."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fakes import FakeCommandRunner
from lockdown.config import InstanceConfig, KmsConfig, ServiceConfig, VolumeConfig
from lockdown.errors import MigrationError
from lockdown.infra.deploy import Deployer
from lockdown.infra.systemd import render_systemd_units
from lockdown.kms.local import KeyfileKeyProvider
from lockdown.system import CommandResult, is_os_root_device


class TestDeployAndSystemd(unittest.TestCase):
    def test_render_systemd_units_prevents_unmounted_start(self) -> None:
        inst = InstanceConfig(
            name="pg-main",
            volume=VolumeConfig(
                mode="loop",
                image_path="/var/lib/lockdown/pg.img",
                size="1G",
                mount_point="/mnt/lockdown/pg-main",
            ),
            service=ServiceConfig(engine="postgresql"),
        )
        units = render_systemd_units(
            inst,
            config_path=Path("/etc/lockdown/lockdown.yaml"),
            service_unit="postgresql",
            unit_dir=Path("/tmp/units"),
            lockdown_bin="/usr/local/bin/lockdown",
        )
        self.assertIn("ExecStart=/usr/local/bin/lockdown", units.mount_unit_content)
        self.assertIn("ExecStop=/usr/local/bin/lockdown", units.mount_unit_content)
        self.assertIsNotNone(units.override_content)
        assert units.override_content is not None
        self.assertIn("Requires=lockdown-mount-pg-main.service", units.override_content)
        self.assertIn("RequiresMountsFor=/mnt/lockdown/pg-main", units.override_content)

    def test_setup_migrates_and_rolls_back_on_health_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "pg-orig"
            src_dir.mkdir()
            (src_dir / "PG_VERSION").write_text("16\n", encoding="utf-8")

            mount_pt = root / "mnt"
            cfg_file = root / "conf.d" / "99-lockdown.conf"
            keyfile = root / "pg.key"
            yaml_path = root / "lockdown.yaml"
            yaml_path.write_text("version: 2\n", encoding="utf-8")

            inst = InstanceConfig(
                name="pg-test",
                volume=VolumeConfig(
                    mode="loop",
                    image_path=str(root / "pg.img"),
                    size="64M",
                    sparse=True,
                    mount_point=str(mount_pt),
                    header_backup_dir=str(root / "headers"),
                ),
                kms=KmsConfig(provider="keyfile", keyfile_path=str(keyfile)),
                service=ServiceConfig(
                    engine="postgresql",
                    source_data_dir=str(src_dir),
                    config_path=str(cfg_file),
                ),
                enable_systemd=True,
            )

            def make_handler(*, healthy: bool):
                def handler(argv: list[str], _inp: bytes | None) -> CommandResult:
                    if argv[:3] == ["losetup", "-f", "--show"]:
                        return CommandResult(command=tuple(argv), returncode=0, stdout="/dev/loop1\n")
                    if argv[:2] == ["cryptsetup", "isLuks"]:
                        return CommandResult(command=tuple(argv), returncode=1)
                    if argv[:2] == ["cryptsetup", "status"]:
                        return CommandResult(command=tuple(argv), returncode=1)
                    if argv[0] == "rsync":
                        src = Path(argv[2].rstrip("/"))
                        dst = Path(argv[3].rstrip("/"))
                        shutil.copytree(src, dst, dirs_exist_ok=True)
                        return CommandResult(command=tuple(argv), returncode=0)
                    if argv[:2] == ["systemctl", "is-active"]:
                        return CommandResult(command=tuple(argv), returncode=0, stdout="active\n")
                    if argv[0] == "pg_isready":
                        return CommandResult(
                            command=tuple(argv),
                            returncode=0 if healthy else 2,
                            stdout="accepting connections" if healthy else "no response",
                        )
                    return CommandResult(command=tuple(argv), returncode=0)

                return handler

            fail_runner = FakeCommandRunner(handler=make_handler(healthy=False))
            deployer_fail = Deployer(fail_runner, os_family="debian", unit_dir=root / "systemd")
            with (
                patch("lockdown.infra.deploy.require_root"),
                patch("lockdown.infra.deploy.resolve_uid_gid", return_value=(None, None)),
                patch("lockdown.infra.deploy.os.chown"),
                self.assertRaises(MigrationError),
            ):
                deployer_fail.setup(inst, KeyfileKeyProvider(keyfile), config_path=yaml_path)

            self.assertTrue((src_dir / "PG_VERSION").is_file())
            self.assertFalse(cfg_file.exists())

            ok_runner = FakeCommandRunner(handler=make_handler(healthy=True))
            deployer_ok = Deployer(ok_runner, os_family="debian", unit_dir=root / "systemd")
            with (
                patch("lockdown.infra.deploy.require_root"),
                patch("lockdown.infra.deploy.resolve_uid_gid", return_value=(None, None)),
                patch("lockdown.infra.deploy.os.chown"),
            ):
                report = deployer_ok.setup(inst, KeyfileKeyProvider(keyfile), config_path=yaml_path)

            self.assertTrue(report.healthy)
            self.assertIsNotNone(report.migrated_from)
            self.assertIsNotNone(report.original_backup_path)
            self.assertTrue(Path(report.original_backup_path or "").is_dir())
            self.assertTrue((mount_pt / "pgdata" / "PG_VERSION").is_file())
            self.assertTrue(cfg_file.is_file())
            self.assertTrue((root / "systemd" / "lockdown-mount-pg-test.service").is_file())

    def test_setup_volume_only_skips_host_db_service_and_prepares_supabase_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mount_pt = root / "mnt"
            keyfile = root / "supa.key"
            yaml_path = root / "lockdown.yaml"
            yaml_path.write_text("version: 2\n", encoding="utf-8")

            inst = InstanceConfig(
                name="supa-docker",
                volume=VolumeConfig(
                    mode="loop",
                    image_path=str(root / "supa.img"),
                    size="64M",
                    sparse=True,
                    mount_point=str(mount_pt),
                    header_backup_dir=str(root / "headers"),
                ),
                kms=KmsConfig(provider="keyfile", keyfile_path=str(keyfile)),
                service=ServiceConfig(engine="supabase"),
                enable_systemd=False,
            )

            def handler(argv: list[str], _inp: bytes | None) -> CommandResult:
                if argv[:3] == ["losetup", "-f", "--show"]:
                    return CommandResult(command=tuple(argv), returncode=0, stdout="/dev/loop2\n")
                if argv[:2] == ["cryptsetup", "isLuks"]:
                    return CommandResult(command=tuple(argv), returncode=1)
                if argv[:2] == ["cryptsetup", "status"]:
                    return CommandResult(command=tuple(argv), returncode=1)
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            deployer = Deployer(runner, os_family="debian", unit_dir=root / "systemd")
            with patch("lockdown.infra.deploy.require_root"):
                report = deployer.setup(
                    inst,
                    KeyfileKeyProvider(keyfile),
                    config_path=yaml_path,
                    volume_only=True,
                )

            self.assertTrue(report.healthy)
            self.assertIn("volume-only", report.health_detail)
            self.assertTrue((mount_pt / "supabase" / "db" / "data").is_dir())
            self.assertTrue((mount_pt / "supabase" / "storage").is_dir())
            self.assertIsNone(report.systemd_unit)
            self.assertFalse(any(c[0] in ("systemctl", "docker", "rsync") for c in runner.commands))

    def test_is_os_root_device_does_not_confuse_sda1_with_sda10(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mounts = Path(tmp) / "mounts"
            mounts.write_text("/dev/sda10 / ext4 rw 0 0\n", encoding="utf-8")
            self.assertFalse(is_os_root_device(Path("/dev/sda1"), mounts))
            self.assertTrue(is_os_root_device(Path("/dev/sda10"), mounts))
            self.assertTrue(is_os_root_device(Path("/dev/sda"), mounts))

            mounts.write_text("/dev/nvme0n1p1 /boot ext4 rw 0 0\n", encoding="utf-8")
            self.assertTrue(is_os_root_device(Path("/dev/nvme0n1"), mounts))
            self.assertFalse(is_os_root_device(Path("/dev/nvme0n1p2"), mounts))


if __name__ == "__main__":
    unittest.main()
